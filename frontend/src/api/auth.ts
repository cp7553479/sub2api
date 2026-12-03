import { apiClient } from './client'
import { refreshAuthTokens, type RefreshTokenResponse } from './tokenRefresh'
import type { CurrentUserResponse, PublicSettings } from '@/types'

export type { RefreshTokenResponse } from './tokenRefresh'

export interface AuthSession {
  access_token: string
  refresh_token: string
  expires_in: number
}

export function setAuthToken(token: string): void {
  localStorage.setItem('auth_token', token)
}
export function setRefreshToken(token: string): void {
  localStorage.setItem('refresh_token', token)
}
export function setTokenExpiresAt(expiresIn: number): void {
  localStorage.setItem('token_expires_at', String(Date.now() + expiresIn * 1000))
}
export function getAuthToken(): string | null {
  return localStorage.getItem('auth_token')
}
export function getRefreshToken(): string | null {
  return localStorage.getItem('refresh_token')
}
export function getTokenExpiresAt(): number | null {
  const value = localStorage.getItem('token_expires_at')
  return value ? Number(value) : null
}
export function clearAuthToken(): void {
  for (const key of ['auth_token', 'refresh_token', 'auth_user', 'token_expires_at']) {
    localStorage.removeItem(key)
  }
}

function persistSession(session: AuthSession, user: CurrentUserResponse): AuthSession & { user: CurrentUserResponse } {
  localStorage.setItem('auth_user', JSON.stringify(user))
  setAuthToken(session.access_token)
  setTokenExpiresAt(session.expires_in)
  setRefreshToken(session.refresh_token)
  return { ...session, user }
}

// 登录的唯一入口是平台 OIDC（SPEC §9）：sub2api 不接触邮箱或密码。
export async function getLoginRedirect(): Promise<string> {
  clearAuthToken()
  const { data } = await apiClient.get<{ authorize_url: string }>('/auth/oidc/start')
  return data.authorize_url
}

// 平台回调后，用一次性中间码换取 sub2api 本地会话。
export type LoginResponse = AuthSession & { user: CurrentUserResponse }

export async function completeLogin(code: string): Promise<LoginResponse> {
  clearAuthToken()
  const { data } = await apiClient.post<AuthSession>('/auth/oidc/complete', { code })
  return establishSession(data)
}

async function establishSession(session: AuthSession): Promise<AuthSession & { user: CurrentUserResponse }> {
  let user: CurrentUserResponse
  try {
    const response = await apiClient.get<CurrentUserResponse>('/auth/me', {
      headers: { Authorization: `Bearer ${session.access_token}` }
    })
    user = response.data
  } catch (admissionError) {
    // 未通过业务准入：撤销刚建立的本地会话，不留残余登录态
    try {
      await apiClient.post<void>('/auth/logout', undefined, {
        headers: { Authorization: `Bearer ${session.access_token}` }
      })
    } catch (rollbackError) {
      const status = (error: unknown) => {
        const value = error as { status?: number; response?: { status?: number } }
        return value?.response?.status ?? value?.status
      }
      console.error('Sign-in admission rollback failed', {
        admissionStatus: status(admissionError), rollbackStatus: status(rollbackError)
      })
    }
    throw admissionError
  }
  return persistSession(session, user)
}

export function getCurrentUser() {
  return apiClient.get<CurrentUserResponse>('/auth/me')
}

// 退出：无论服务端是否可达都清本地状态，不留可操作的已退出界面。
export async function logout(): Promise<void> {
  const token = getAuthToken()
  try {
    if (token) {
      await apiClient.post<void>('/auth/logout', undefined, {
        headers: { Authorization: `Bearer ${token}` }
      })
    }
  } finally {
    clearAuthToken()
  }
}

export function refreshToken(): Promise<RefreshTokenResponse> {
  return refreshAuthTokens()
}

export function isAuthenticated(): boolean {
  return getAuthToken() !== null
}

export async function getPublicSettings(): Promise<PublicSettings> {
  const { data } = await apiClient.get<PublicSettings>('/settings/public')
  return data
}

export const authAPI = {
  getLoginRedirect, completeLogin, getCurrentUser, logout, refreshToken,
  isAuthenticated, setAuthToken, setRefreshToken, setTokenExpiresAt, getAuthToken,
  getRefreshToken, getTokenExpiresAt, clearAuthToken, getPublicSettings
}
export default authAPI
