import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { api, ApiError } from '../src/lib/api'
import App from '../src/App.vue'

vi.mock('../src/lib/api', async original => ({
  ...(await original<typeof import('../src/lib/api')>()), api: vi.fn(),
}))
const mock = vi.mocked(api)
const meta = { expires_in: 300, resend_after: 60 }
const password = 'fixture-new-password'
let wrapper: VueWrapper
afterEach(() => {
  wrapper?.unmount()
  vi.useRealTimers()
  mock.mockReset()
  localStorage.clear()
  sessionStorage.clear()
  history.replaceState(null, '', '/')
})
function button(text: string) {
  return wrapper.findAll('button').find(node => node.text() === text)!
}
async function submit() {
  await wrapper.get('form').trigger('submit')
  await flushPromises()
}
async function open() {
  mock.mockRejectedValueOnce(new ApiError('请登录', 401)).mockResolvedValueOnce({ verification_required: false })
  wrapper = mount(App)
  await flushPromises()
  await wrapper.get('#login-username').setValue('manager')
  await wrapper.get('#login-password').setValue('old-password')
  await button('忘记密码？').trigger('click')
  expect((wrapper.get('#reset-username').element as HTMLInputElement).value).toBe('manager')
  mock.mockClear()
}
async function start() {
  await open()
  mock.mockResolvedValueOnce(meta)
  await submit()
  expect(wrapper.text()).toContain('05:00')
  expect(button('60 秒后可重新发送').attributes('disabled')).toBeDefined()
}
async function verify() {
  await start()
  mock.mockResolvedValueOnce({ expires_in: 120 })
  await wrapper.get('#reset-code').setValue('012345')
  await submit()
  await wrapper.get('#reset-password').setValue(password)
  await wrapper.get('#reset-confirm').setValue(password)
}

describe('登录页忘记密码', () => {
  it('只提交账号、验证码和新密码，成功后仍需走原登录验证', async () => {
    await verify()
    await wrapper.get('#reset-confirm').setValue('different')
    await submit()
    expect(wrapper.text()).toContain('两次输入的新密码不一致')
    expect(api).toHaveBeenCalledTimes(2)
    await wrapper.get('#reset-confirm').setValue(password)
    mock.mockResolvedValueOnce({ ok: true })
    await submit()
    expect(mock.mock.calls.map(([path, opts]) => [path, opts?.body])).toEqual([
      ['/api/login/reset/start', { username: 'manager' }],
      ['/api/login/reset/verify', { code: '012345' }],
      ['/api/login/reset/complete', { new_password: password }],
    ])
    expect(wrapper.text()).toContain('密码已重置，请使用新密码登录')
    expect((wrapper.get('#login-password').element as HTMLInputElement).value).toBe('')
    expect(localStorage.length + sessionStorage.length).toBe(0)
    mock.mockResolvedValueOnce({ ...meta, verification_required: true, email_masked: 'm***@example.com' })
    await wrapper.get('#login-password').setValue(password)
    await submit()
    await vi.waitFor(() => expect(wrapper.find('#login-code').exists()).toBe(true))
    expect(wrapper.text()).not.toContain('忘记密码')
    expect(wrapper.text()).not.toContain('密码已重置')
  })

  it('防止重复发信，返回登录撤销找回验证并清空原密码', async () => {
    await open()
    let resolve!: (value: typeof meta) => void
    mock.mockImplementationOnce(() => new Promise<typeof meta>(done => { resolve = done }))
    await submit()
    await submit()
    expect(mock).toHaveBeenCalledTimes(1)
    resolve(meta)
    await flushPromises()
    await wrapper.get('#reset-code').setValue('012345')
    mock.mockResolvedValueOnce({ ok: true })
    await button('返回登录').trigger('click')
    await flushPromises()
    expect(mock).toHaveBeenLastCalledWith('/api/login/reset/cancel', expect.objectContaining({ body: {} }))
    expect((wrapper.get('#login-password').element as HTMLInputElement).value).toBe('')
  })

  it('允许到期重发，旧码自动清理，挑战失效回到账号步骤', async () => {
    vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] })
    await start()
    await wrapper.get('#reset-code').setValue('123456')
    await vi.advanceTimersByTimeAsync(301000)
    expect(wrapper.text()).toContain('验证码已过期')
    mock.mockResolvedValueOnce(meta)
    await button('重新发送验证码').trigger('click')
    await flushPromises()
    expect(mock).toHaveBeenLastCalledWith('/api/login/reset/resend', expect.objectContaining({ body: {} }))
    expect((wrapper.get('#reset-code').element as HTMLInputElement).value).toBe('')
    mock.mockRejectedValueOnce(new ApiError('验证已失效', 410, 'reset_expired'))
    await wrapper.get('#reset-code').setValue('123456')
    await submit()
    expect(wrapper.text()).toContain('验证已失效')
    expect(wrapper.find('#reset-username').exists()).toBe(true)
  })

  it('拒绝超出原登录框输入上限或服务端长度不足的新密码', async () => {
    await verify()
    for (const value of ['😀'.repeat(6), '😀'.repeat(65)]) {
      await wrapper.get('#reset-password').setValue(value)
      await wrapper.get('#reset-confirm').setValue(value)
      await submit()
      expect(wrapper.text()).toContain('新密码须为 12～128 个字符')
    }
    expect(mock).toHaveBeenCalledTimes(2)
  })

  it('改密结果未知时不重试、不显示成功、不自动登录', async () => {
    await verify()
    mock.mockRejectedValueOnce(new ApiError('网络中断'))
    await submit()
    expect(wrapper.text()).toContain('暂时无法确认是否重置成功')
    expect(wrapper.find('#login-password').exists()).toBe(true)
    expect(wrapper.find('.notice-success').exists()).toBe(false)
    expect(mock).toHaveBeenCalledTimes(3)
  })

  it('授权过期自动清空密码并返回第一步', async () => {
    vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] })
    await verify()
    await vi.advanceTimersByTimeAsync(120000)
    expect(wrapper.text()).toContain('重置授权已过期')
    expect(wrapper.find('#reset-password').exists()).toBe(false)
    expect(mock).toHaveBeenCalledTimes(2)
  })
})
