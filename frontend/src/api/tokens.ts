import ApiClient from '@/api/ApiClient.ts';
import type { ApiToken, CreateApiTokenRequest, CreateApiTokenResponse } from '@/types/ApiToken';

export const fetchApiTokens = async (): Promise<ApiToken[]> => {
    return await ApiClient.get<ApiToken[]>('/tokens');
};

export const createApiToken = async (req: CreateApiTokenRequest): Promise<CreateApiTokenResponse> => {
    return await ApiClient.post<CreateApiTokenResponse>('/tokens', req);
};

export const deleteApiToken = async (id: number): Promise<void> => {
    await ApiClient.delete<void>(`/tokens/${id}`);
};
