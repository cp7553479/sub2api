import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import LoginView from '../LoginView.vue'
import OidcCallbackView from '../OidcCallbackView.vue'

const { auth, app, push, replace, query } = vi.hoisted(() => ({
  auth: { startLogin: vi.fn(), completeLogin: vi.fn(), isAdmin: false },
  app: { siteName: 'Sub2API', showError: vi.fn(), publicSettingsLoaded: true, cachedPublicSettings: {} as Record<string, unknown> },
  push: vi.fn(), replace: vi.fn(), query: {} as Record<string, unknown>
}))
vi.mock('@/stores', () => ({ useAuthStore: () => auth, useAppStore: () => app }))
vi.mock('@/stores/app', () => ({ useAppStore: () => app }))
vi.mock('vue-router', () => ({ useRouter: () => ({ push, replace }), useRoute: () => ({ query }) }))
vi.mock('vue-i18n', () => ({ useI18n: () => ({ t: (key: string) => key }) }))
vi.mock('@/components/layout', () => ({ AuthLayout: { template: '<main><slot /><slot name="footer" /></main>' } }))
const options = { global: { stubs: { RouterLink: { template: '<a><slot /></a>' } } } }

describe('platform sign-in screens', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    app.cachedPublicSettings = {}
    for (const k of Object.keys(query)) delete query[k]
    auth.startLogin.mockResolvedValue(undefined)
    auth.completeLogin.mockResolvedValue({ id: 7, role: 'user' })
  })

  it('offers OIDC as the only sign-in path and collects no credentials', async () => {
    const wrapper = mount(LoginView, options)
    expect(wrapper.find('input[type="email"]').exists()).toBe(false)
    expect(wrapper.find('input[type="password"]').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('/register')
    await wrapper.get('button[type="button"]').trigger('click')
    await flushPromises()
    expect(auth.startLogin).toHaveBeenCalledTimes(1)
  })

  it('keeps the button disabled while starting and re-enables it only when starting fails', async () => {
    let failStart!: (e: Error) => void
    auth.startLogin.mockImplementationOnce(() => new Promise<void>((_resolve, reject) => { failStart = reject }))
    const wrapper = mount(LoginView, options)
    await wrapper.get('button[type="button"]').trigger('click')
    expect(wrapper.get('button').attributes('disabled')).toBeDefined()
    failStart(new Error('offline'))
    await flushPromises()
    expect(app.showError).toHaveBeenCalledTimes(1)
    expect(wrapper.get('button').attributes('disabled')).toBeUndefined()
  })

  it('retains the configured site-document acknowledgement gate', async () => {
    app.cachedPublicSettings = {
      login_agreement_enabled: true, login_agreement_mode: 'checkbox', login_agreement_revision: 'terms-v1',
      login_agreement_documents: [{ id: 'terms', title: 'Terms', content_md: 'Terms content' }]
    }
    const wrapper = mount(LoginView, options)
    await wrapper.get('button[type="button"]').trigger('click')
    expect(auth.startLogin).not.toHaveBeenCalled()
    await wrapper.get('#login-agreement-consent').setValue(true)
    await wrapper.get('button[type="button"]').trigger('click')
    await flushPromises()
    expect(auth.startLogin).toHaveBeenCalledTimes(1)
    expect(JSON.parse(localStorage.getItem('sub2api_login_agreement_consent')!).revision).toBe('terms-v1')
  })

  it('explains a denied or failed platform round-trip without a sign-in form', async () => {
    query.error = 'oidc_denied'
    const wrapper = mount(LoginView, options)
    expect(wrapper.get('[role="alert"]').text()).toBe('auth.oidc.denied')
  })

  it('completes sign-in with the one-time handover code and routes to business resources', async () => {
    query.code = 'handover-code'
    mount(OidcCallbackView, options)
    await flushPromises()
    expect(auth.completeLogin).toHaveBeenCalledWith('handover-code')
    expect(replace).toHaveBeenCalledWith('/dashboard')
  })

  it('sends the user back to login when the handover code is missing or rejected', async () => {
    auth.completeLogin.mockRejectedValueOnce({ status: 401 })
    query.code = 'bad-code'
    mount(OidcCallbackView, options)
    await flushPromises()
    expect(replace).toHaveBeenCalledWith({ path: '/login', query: { error: 'oidc_failed' } })
  })
})
