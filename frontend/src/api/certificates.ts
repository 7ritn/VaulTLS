import ApiClient from './ApiClient';
import type {Certificate, ProfileVariant} from '@/types/Certificate';
import type {CertificateRequirements, ImportUserCertificateRequest} from "@/types/CertificateRequirements.ts";

export const fetchCertificates = async (): Promise<Certificate[]> => {
    return await ApiClient.get<Certificate[]>('/certificates');
};

export const fetchCertificatePassword = async (id: number): Promise<string> => {
    return await ApiClient.get<string>(`/certificates/${id}/password`);
};

export const downloadCertificate = async (id: number): Promise<void> => {
    return await ApiClient.download(`/certificates/${id}/download`);
};

export const downloadCertificateProfile = async (id: number, variant: ProfileVariant): Promise<void> => {
    return await ApiClient.download(`/certificates/${id}/profile`, { variant });
};

export const createCertificate = async (certReq: CertificateRequirements): Promise<number> => {
    const cert = await ApiClient.post<Certificate>('/certificates', certReq);
    return cert.id;
};

export const importCertificate = async (importReq: ImportUserCertificateRequest): Promise<Certificate> => {
    return await ApiClient.post<Certificate>('/certificates/import', importReq);
};

export const deleteCertificate = async (id: number): Promise<void> => {
    await ApiClient.delete<void>(`/certificates/${id}`);
};

export const revokeCertificate = async (id: number): Promise<void> => {
    await ApiClient.post<void>(`/certificates/${id}/revoke`);
};
