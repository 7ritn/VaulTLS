import { defineStore } from 'pinia';
import type { ApiToken, CreateApiTokenRequest, CreateApiTokenResponse } from '@/types/ApiToken';
import { createApiToken, deleteApiToken, fetchApiTokens } from '@/api/tokens.ts';
import axios from 'axios';

export const useApiTokenStore = defineStore('apiToken', {
    state: () => ({
        tokens: [] as ApiToken[],
        loading: false,
        error: null as string | null,
    }),

    actions: {
        async fetchTokens(): Promise<void> {
            this.loading = true;
            this.error = null;
            try {
                this.tokens = await fetchApiTokens();
            } catch (err) {
                if (axios.isAxiosError(err)) {
                    this.error = 'Failed to fetch the API tokens: ' + err.response?.data?.error;
                } else {
                    this.error = 'Failed to fetch the API tokens';
                }
                console.error(err);
            } finally {
                this.loading = false;
            }
        },

        // Returns the new token, which is deliberately not kept in the store
        async createToken(req: CreateApiTokenRequest): Promise<CreateApiTokenResponse | null> {
            this.loading = true;
            this.error = null;
            try {
                const response = await createApiToken(req);
                await this.fetchTokens();
                return response;
            } catch (err) {
                if (axios.isAxiosError(err)) {
                    this.error = 'Failed to create the API token: ' + err.response?.data?.error;
                } else {
                    this.error = 'Failed to create the API token';
                }
                console.error(err);
                return null;
            } finally {
                this.loading = false;
            }
        },

        async deleteToken(id: number): Promise<void> {
            this.loading = true;
            this.error = null;
            try {
                await deleteApiToken(id);
                await this.fetchTokens();
            } catch (err) {
                if (axios.isAxiosError(err)) {
                    this.error = 'Failed to delete the API token: ' + err.response?.data?.error;
                } else {
                    this.error = 'Failed to delete the API token';
                }
                console.error(err);
            } finally {
                this.loading = false;
            }
        },
    },
});
