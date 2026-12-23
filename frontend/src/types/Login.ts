import {ValidityUnit} from "@/types/ValidityUnit.ts";
import type {KeyAlgorithm} from "@/types/KeyAlgorithm.ts";

export interface SetupReq {
    name: string,
    email: string,
    ca_name: string,
    validity_duration: number,
    validity_unit: ValidityUnit,
    password: string | null;
    default_language: string;
    key_algorithm: KeyAlgorithm;
}

export interface IsSetupResponse {
    setup: boolean,
    password: boolean,
    oidc: string,
    default_language: string;
    apple_profile_minimal: boolean;
    apple_profile_complete: boolean;
}

export interface ChangePasswordReq {
    old_password: string | null,
    new_password: string;
}