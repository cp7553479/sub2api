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

  it('exchanges the one-time handover code, then fetches the bigint business identity before committing', async () => {
    post.mockImplementationOnce(async () => { expect(localStorage.getItem('auth_token')).toBeNull(); return { data: session } })
    const { completeLogin } = await import('@/api/auth')
    const result = await completeLogin('handover-code')
    expect(post).toHaveBeenNthCalledWith(1, '/auth/oidc/complete', { code: 'handover-code' })
    expect(get).toHaveBeenCalledWith('/auth/me', { headers: { Authorization: 'Bearer local-access' } })
    expect(result.user.id).toBe(17)
    expect(localStorage.getItem('refresh_token')).toBe('local-refresh')
    expect(JSON.parse(localStorage.getItem('auth_user')!).id).toBe(17)
  })

  it('revokes the new local session after rejected business admission', async () => {
    const rejection = { status: 403, message: 'Account disabled' }
    get.mockRejectedValueOnce(rejection)
    const { completeLogin } = await import('@/api/auth')
    await expect(completeLogin('handover-code')).rejects.toBe(rejection)
    expect(post).toHaveBeenLastCalledWith('/auth/logout', undefined, { headers: { Authorization: 'Bearer local-access' } })
    expect(localStorage.length).toBe(0)
  })

  it('awaits admission rollback before returning the admission error', async () => {
    let completeRollback!: () => void
    get.mockRejectedValueOnce({ status: 503 })
    // 第一次 post 是换取会话（成功），第二次才是准入失败后的回滚（挂起）
    post.mockResolvedValueOnce({ data: session }).mockImplementationOnce(() => new Promise((resolve) => { completeRollback = () => resolve({ data: undefined }) }))
    const { completeLogin } = await import('@/api/auth')
    const rejected = vi.fn()
    const pending = completeLogin('handover-code').catch(rejected)
    await vi.waitFor(() => expect(post).toHaveBeenCalledTimes(2))
    expect(rejected).not.toHaveBeenCalled()
    completeRollback()
    await pending
    expect(rejected).toHaveBeenCalledTimes(1)
  })

  it('reports a failed rollback without logging credentials', async () => {
    const diagnostic = vi.spyOn(console, 'error').mockImplementation(() => {})
    get.mockRejectedValueOnce({ status: 403 })
    post.mockResolvedValueOnce({ data: session }).mockRejectedValueOnce({ response: { status: 503 } })
    const { completeLogin } = await import('@/api/auth')
    await expect(completeLogin('handover-code')).rejects.toMatchObject({ status: 403 })
    expect(diagnostic).toHaveBeenCalledWith('Sign-in admission rollback failed', { admissionStatus: 403, rollbackStatus: 503 })
    expect(JSON.stringify(diagnostic.mock.calls)).not.toContain('local-access')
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
