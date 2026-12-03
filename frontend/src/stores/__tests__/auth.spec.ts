import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'

const { getLoginRedirect, completeLogin, logout, getCurrentUser, refreshToken } = vi.hoisted(() => ({
  getLoginRedirect: vi.fn(), completeLogin: vi.fn(), logout: vi.fn(), getCurrentUser: vi.fn(), refreshToken: vi.fn()
}))
vi.mock('@/api', () => ({ authAPI: {
  getLoginRedirect, completeLogin, logout, getCurrentUser, refreshToken,
  getAuthToken: () => localStorage.getItem('auth_token'),
  getRefreshToken: () => localStorage.getItem('refresh_token'),
  getTokenExpiresAt: () => Number(localStorage.getItem('token_expires_at')) || null,
  clearAuthToken: () => localStorage.clear()
} }))
const user = { id: 7, role: 'user', email: 'user@example.test', balance: 3 }
const session = { access_token: 'local-access', refresh_token: 'local-refresh', expires_in: 3600, user }

describe('OIDC-backed auth store', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.useFakeTimers()
    vi.clearAllMocks()
    localStorage.clear()
    vi.stubGlobal('window', { ...window, location: { ...window.location, assign: vi.fn() } })
    completeLogin.mockImplementation(async () => {
      localStorage.setItem('auth_token', 'local-access')
      localStorage.setItem('refresh_token', 'local-refresh')
      localStorage.setItem('token_expires_at', String(Date.now() + 3600_000))
      return session
    })
  })
  afterEach(() => { vi.clearAllTimers(); vi.useRealTimers(); vi.unstubAllGlobals() })

  it('startLogin clears any previous session and sends the browser to the platform authorize URL', async () => {
    localStorage.setItem('auth_token', 'stale')
    getLoginRedirect.mockResolvedValueOnce('https://identity.example.test/oauth/authorize?state=s')
    const store = useAuthStore()
    await store.startLogin()
    expect(localStorage.length).toBe(0)
    expect(window.location.assign).toHaveBeenCalledWith('https://identity.example.test/oauth/authorize?state=s')
  })

  it('stores the business identity and the local session after the callback completes', async () => {
    const store = useAuthStore()
    await store.completeLogin('handover-code')
    expect(completeLogin).toHaveBeenCalledWith('handover-code')
    expect(store.user).toEqual(user)
    expect(store.token).toBe('local-access')
    expect(store.isAuthenticated).toBe(true)
    expect(store.isAdmin).toBe(false)
  })

  it('restores current permissions from business me instead of trusting cached admin metadata', async () => {
    localStorage.setItem('auth_token', 'local-access')
    localStorage.setItem('auth_user', JSON.stringify({ ...user, role: 'admin' }))
    getCurrentUser.mockResolvedValueOnce({ data: user })
    const store = useAuthStore()
    expect(store.isAuthenticated).toBe(false)
    await store.checkAuth()
    expect(store.isAdmin).toBe(false)
    expect(store.user).toEqual(user)
  })

  it('clears invalid or disabled sessions during restoration', async () => {
    localStorage.setItem('auth_token', 'local-access')
    getCurrentUser.mockRejectedValueOnce({ status: 403 })
    const store = useAuthStore()
    await expect(store.checkAuth()).rejects.toMatchObject({ status: 403 })
    expect(store.isAuthenticated).toBe(false)
    expect(localStorage.length).toBe(0)
  })

  it('leaves no session behind when the handover code is rejected', async () => {
    completeLogin.mockRejectedValueOnce({ status: 401 })
    const store = useAuthStore()
    await expect(store.completeLogin('bad-code')).rejects.toMatchObject({ status: 401 })
    expect(store.isAuthenticated).toBe(false)
    expect(localStorage.length).toBe(0)
  })

  it('refreshes short-lived local tokens without entering an immediate refresh loop', async () => {
    completeLogin.mockImplementationOnce(async () => {
      localStorage.setItem('auth_token', 'short-access')
      localStorage.setItem('refresh_token', 'short-refresh')
      localStorage.setItem('token_expires_at', String(Date.now() + 1000))
      return { ...session, access_token: 'short-access', expires_in: 1 }
    })
    refreshToken.mockImplementation(async () => {
      localStorage.setItem('auth_token', 'rotated-access')
      localStorage.setItem('token_expires_at', String(Date.now() + 60_000))
      return { access_token: 'rotated-access', refresh_token: 'rotated-refresh', expires_in: 60 }
    })
    const store = useAuthStore()
    await store.completeLogin('handover-code')
    await vi.advanceTimersByTimeAsync(400)
    expect(refreshToken).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(1000)
    expect(refreshToken).toHaveBeenCalledTimes(1)
    expect(store.token).toBe('rotated-access')
  })

  it('always clears the local session on logout, even when server-side revocation fails', async () => {
    const store = useAuthStore()
    await store.completeLogin('handover-code')
    logout.mockRejectedValueOnce(new Error('Auth unavailable'))
    await expect(store.logout()).resolves.toBeUndefined()
    expect(store.isAuthenticated).toBe(false)
    expect(localStorage.length).toBe(0)
  })
})
