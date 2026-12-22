use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use anyhow::Result;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::x509::X509;
use uuid::Uuid;
use crate::ApiError;
use crate::certs::common::{Certificate, CA};
use crate::certs::tls_cert::{get_x509, is_issued_by};
use crate::data::enums::{CAType, CertData};

/// The CAs that a complete profile installs next to the client certificate.
pub(crate) struct ProfileCAs {
    pub(crate) root: CA,
    pub(crate) intermediate: Option<CA>,
}

impl ProfileCAs {
    /// Installing a root makes the device trust it, so this fails unless the CAs really issued the certificate.
    pub(crate) fn verify(&self, cert: &Certificate) -> Result<(), ApiError> {
        let issuer = self.intermediate.as_ref().unwrap_or(&self.root);
        if issuer.ca_type != CAType::TLS || self.root.ca_type != CAType::TLS {
            return Err(ApiError::BadRequest("The CA of this certificate is not a TLS CA".to_string()));
        }
        let leaf = get_x509(cert)?.ok_or_else(|| ApiError::BadRequest("Not a TLS certificate".to_string()))?;
        let issuer_cert = X509::from_der(&issuer.cert)?;
        let root_cert = X509::from_der(&self.root.cert)?;

        if !is_issued_by(&leaf, &issuer_cert) {
            return Err(ApiError::BadRequest(format!("The certificate was not issued by the CA {}", issuer.id)));
        }
        if self.intermediate.is_some() && !is_issued_by(&issuer_cert, &root_cert) {
            return Err(ApiError::BadRequest(format!("The CA {} was not issued by its parent CA {}", issuer.id, self.root.id)));
        }
        // An intermediate CA can be imported without its parent
        if !is_issued_by(&root_cert, &root_cert) {
            return Err(ApiError::BadRequest(format!("The CA {} is not a root CA and has no parent CA", self.root.id)));
        }
        Ok(())
    }
}

/// Builds an unsigned Apple configuration profile (.mobileconfig) for a TLS client certificate.
/// With `cas`, the profile also contains the PKCS#12 password and the CA certificates.
pub(crate) fn build_profile(cert: &Certificate, cas: Option<&ProfileCAs>, jwt_key: &[u8]) -> Result<Vec<u8>, ApiError> {
    let CertData::Pkcs12(p12) = &cert.data else {
        return Err(ApiError::BadRequest("The certificate is not stored as PKCS#12".to_string()));
    };
    let identifier = profile_identifier(cert.id, jwt_key)?;

    let password = match cas {
        Some(_) if !cert.password.chars().all(is_xml_char) =>
            return Err(ApiError::BadRequest("The certificate password contains characters that a profile cannot represent".to_string())),
        Some(_) => Some(cert.password.as_str()),
        None => None,
    };
    let mut payloads = certificate_payload("com.apple.security.pkcs12", &format!("{identifier}.pkcs12"), &cert.name.cn, p12, password);
    if let Some(cas) = cas {
        payloads += &certificate_payload("com.apple.security.root", &format!("{identifier}.root"), &cas.root.name.cn, &cas.root.cert, None);
        if let Some(intermediate) = &cas.intermediate {
            payloads += &certificate_payload("com.apple.security.pkcs1", &format!("{identifier}.intermediate"), &intermediate.name.cn, &intermediate.cert, None);
        }
    }

    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
{}<key>PayloadContent</key>
<array>
{payloads}</array>
</dict>
</plist>
"#,
        common_keys("Configuration", &identifier, &cert.name.cn)
    ).into_bytes())
}

/// Stable per instance and certificate, so that installing a profile again replaces the previous one.
/// The JWT key is the only value that is unique to an instance and does not change with its settings.
fn profile_identifier(cert_id: i64, jwt_key: &[u8]) -> Result<String> {
    let key = PKey::hmac(jwt_key)?;
    let instance = Signer::new(MessageDigest::sha256(), &key)?.sign_oneshot_to_vec(b"apple-profile-instance")?;
    let instance: String = instance[..16].iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("vaultls.{instance}.certificate.{cert_id}"))
}

fn certificate_payload(payload_type: &str, identifier: &str, name: &str, content: &[u8], password: Option<&str>) -> String {
    let password = password
        .map(|password| format!("<key>Password</key>\n<string>{}</string>\n", xml_escape(password)))
        .unwrap_or_default();
    format!(
        "<dict>\n{}{password}<key>PayloadContent</key>\n<data>{}</data>\n</dict>\n",
        common_keys(payload_type, identifier, name),
        BASE64_STANDARD.encode(content)
    )
}

fn common_keys(payload_type: &str, identifier: &str, name: &str) -> String {
    format!(
        "<key>PayloadType</key>\n<string>{payload_type}</string>\n\
        <key>PayloadVersion</key>\n<integer>1</integer>\n\
        <key>PayloadIdentifier</key>\n<string>{identifier}</string>\n\
        <key>PayloadUUID</key>\n<string>{}</string>\n\
        <key>PayloadDisplayName</key>\n<string>{}</string>\n",
        Uuid::new_v4().to_string().to_uppercase(),
        xml_escape(name)
    )
}

/// Whether XML 1.0 can represent the character at all, escaped or not.
fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{FFFD}' | '\u{10000}'..)
}

/// Escapes text for an XML element. Characters that XML cannot represent are replaced.
fn xml_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            // XML parsers turn a literal carriage return into a line feed
            '\r' => escaped.push_str("&#13;"),
            c if is_xml_char(c) => escaped.push(c),
            _ => escaped.push('\u{FFFD}'),
        }
    }
    escaped
}

/// The name is user input and ends up in a quoted header value.
pub(crate) fn profile_file_name(name: &str) -> String {
    let name: String = name.chars()
        .map(|c| if c.is_ascii_alphanumeric() || " ._-@".contains(c) { c } else { '_' })
        .collect();
    format!("{name}.mobileconfig")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_xml() {
        assert_eq!(xml_escape("a&b<c>\"d'\r\né😀"), "a&amp;b&lt;c&gt;\"d'&#13;\né😀");
        assert_eq!(xml_escape("a\u{0}b\u{1b}c\u{ffff}"), "a\u{fffd}b\u{fffd}c\u{fffd}");
    }

    #[test]
    fn file_name_is_safe_in_a_header() {
        assert_eq!(profile_file_name("Test Cert"), "Test Cert.mobileconfig");
        assert_eq!(profile_file_name("a\"; b\r\nX: ü/\\"), "a__ b__X_ ___.mobileconfig");
    }

    #[test]
    fn identifier_is_stable_per_instance_and_certificate() {
        let identifier = profile_identifier(1, b"key").unwrap();
        assert_eq!(identifier, profile_identifier(1, b"key").unwrap());
        assert_ne!(identifier, profile_identifier(2, b"key").unwrap());
        assert_ne!(identifier, profile_identifier(1, b"other key").unwrap());
    }
}
