import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const { post, get } = vi.hoisted(() => ({ post: vi.fn(), get: vi.fn() }))
vi.mock('@/api/client', () => ({ apiClient: { get, post } }))
vi.mock('@/api/tokenRefresh', () => ({ refreshAuthTokens: vi.fn() }))

const session = { access_token: 'local-access', refresh_token: 'local-refresh', expires_in: 3600 }
const businessUser = { id: 17, email: 'user@example.test', role: 'user', balance: 4, run_mode: 'standard' }

describe('OIDC session API', () => {
  beforeEach(() => {
    localStorage.clear()
    vi.clearAllMocks()
    get.mockImplementation(async (path: string) => path === '/auth/oidc/start'
      ? { data: { authorize_url: 'https://identity.example.test/oauth/authorize?state=s' } }
      : { data: businessUser })
    post.mockResolvedValue({ data: session })
  })
  afterEach(() => vi.restoreAllMocks())

  it('starts sign-in by fetching the platform authorize URL and never posts credentials', async () => {
    localStorage.setItem('auth_token', 'stale')
    const { getLoginRedirect } = await import('@/api/auth')
    await expect(getLoginRedirect()).resolves.toBe('https://identity.example.test/oauth/authorize?state=s')
    expect(get).toHaveBeenCalledWith('/auth/oidc/start')
    expect(post).not.toHaveBeenCalled()
    expect(localStorage.length).toBe(0)
  })

  it('commits the session and the business identity returned by the handover exchange', async () => {
    post.mockImplementationOnce(async () => { expect(localStorage.getItem('auth_token')).toBeNull(); return { data: { ...session, user: businessUser } } })
    const { completeLogin } = await import('@/api/auth')
    const result = await completeLogin('handover-code')
    expect(post).toHaveBeenCalledWith('/auth/oidc/complete', { code: 'handover-code' })
    // 准入在后端同一请求内完成，前端不再单独请求 /auth/me
    expect(get).not.toHaveBeenCalled()
    expect(result.user.id).toBe(17)
    expect(localStorage.getItem('refresh_token')).toBe('local-refresh')
    expect(JSON.parse(localStorage.getItem('auth_user')!).id).toBe(17)
  })

  it('leaves no local session when the backend rejects the handover exchange', async () => {
    post.mockRejectedValueOnce({ response: { status: 403, data: { message: 'no access' } } })
    const { completeLogin } = await import('@/api/auth')
    await expect(completeLogin('bad-code')).rejects.toMatchObject({ response: { status: 403 } })
    expect(localStorage.length).toBe(0)
  })




  it('clears the local session on logout even when the server cannot revoke it', async () => {
    localStorage.setItem('auth_token', 'local-access')
    localStorage.setItem('refresh_token', 'local-refresh')
    post.mockRejectedValueOnce(new Error('Auth unavailable'))
    const { logout } = await import('@/api/auth')
    await expect(logout()).rejects.toThrow('Auth unavailable')
    expect(localStorage.getItem('auth_token')).toBeNull()
    expect(localStorage.getItem('refresh_token')).toBeNull()
  })

  it('no longer exposes password registration or platform account mutation', async () => {
    const auth = await import('@/api/auth')
    expect('login' in auth).toBe(false)
    expect('register' in auth).toBe(false)
    expect('updateAccount' in auth).toBe(false)
    expect('getPlatformUser' in auth).toBe(false)
  })
})
