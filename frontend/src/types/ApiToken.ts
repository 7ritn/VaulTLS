export interface ApiToken {
  id: number;
  name: string;
  user_id: number;
  created_on: number;
  expires_on: number;
  last_used_on: number | null;
}

export interface CreateApiTokenRequest {
  name: string;
  user_id: number;
  expires_on: number;
}

export interface CreateApiTokenResponse {
  id: number;
  token: string;
}
