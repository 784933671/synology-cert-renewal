<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, reactive, ref } from 'vue'
import { Button as AButton, Form as AForm, Input as AInput } from 'ant-design-vue'
import { api, ApiError, errorText, isUnknownResult } from '../lib/api'
import NoticeBar from './NoticeBar.vue'
import AppIcon from './AppIcon.vue'

const AFormItem = AForm.Item
const AInputPassword = AInput.Password
const props = defineProps<{ username: string }>()
const emit = defineEmits<{ back: [username: string, state: 'success' | 'unknown' | ''] }>()
const steps = {
  start: { title: '忘记密码', hint: '验证码将发送至该账号绑定的登录邮箱。', submit: '发送验证码', field: 'reset-username' },
  verify: { title: '验证登录邮箱', hint: '请输入邮件中的 6 位验证码以重置密码。', submit: '验证并继续', field: 'reset-code' },
  complete: { title: '设置新密码', hint: '请使用 12～128 个字符，避免与原密码相同。', submit: '重置密码', field: 'reset-password' },
}
type Action = keyof typeof steps | 'resend' | 'cancel'
interface Result { expires_in?: number; resend_after?: number; ok?: boolean }
const step = ref<keyof typeof steps>('start')
const pending = ref<Action | null>(null)
const busy = computed(() => pending.value !== null)
const error = ref('')
const form = reactive({ username: props.username, code: '', password: '', confirm: '' })
const controller = new AbortController()
const now = ref(Date.now()), expiresAt = ref(0), resendAt = ref(0)
const remaining = computed(() => Math.max(0, Math.ceil((expiresAt.value - now.value) / 1000)))
const resendAfter = computed(() => Math.max(0, Math.ceil((resendAt.value - now.value) / 1000)))
const countdown = computed(() => [Math.floor(remaining.value / 60), remaining.value % 60]
  .map(value => String(value).padStart(2, '0')).join(':'))

function clearSecrets() {
  form.code = form.password = form.confirm = ''
}
function focusField() {
  nextTick(() => document.getElementById(steps[step.value].field)?.focus())
}
function restart(message: string) {
  clearSecrets()
  step.value = 'start'
  error.value = message
  focusField()
}
const timer = setInterval(() => {
  now.value = Date.now()
  if (step.value === 'complete' && !busy.value && !remaining.value) restart('重置授权已过期，请重新验证邮箱。')
}, 1000)
onMounted(focusField)
onUnmounted(() => {
  controller.abort()
  clearInterval(timer)
  clearSecrets()
})

async function run(action: Action) {
  if (busy.value || (action === 'resend' && resendAfter.value)) return
  const username = form.username.trim()
  if (action === 'cancel' && step.value === 'start') return emit('back', username, '')
  error.value = ''
  if (action === 'start' && !/^[A-Za-z0-9_.-]{3,64}$/.test(username)) {
    error.value = '请输入正确的管理员账号。'
    return
  }
  if (action === 'verify' && (!remaining.value || !/^[0-9]{6}$/.test(form.code))) {
    error.value = '请输入 6 位数字验证码。'
    return
  }
  if (action === 'complete') {
    // 最短长度按服务端字符数计算，上限同时兼容原登录框的 maxlength。
    if (form.password.length > 128 || [...form.password].length < 12 || /[\x00-\x1f\x7f]/.test(form.password)) {
      error.value = '新密码须为 12～128 个字符，且不能包含控制字符。'
      return
    }
    if (form.password !== form.confirm) {
      error.value = '两次输入的新密码不一致。'
      return
    }
  }
  pending.value = action
  const body = action === 'start' ? { username } : action === 'verify' ? { code: form.code }
    : action === 'complete' ? { new_password: form.password } : {}
  clearSecrets()
  try {
    const result = await api<Result>('/api/login/reset/' + action, { method: 'POST', body, signal: controller.signal })
    if (controller.signal.aborted) return
    if (action === 'cancel') return emit('back', username, '')
    if (action === 'complete') return emit('back', username, result?.ok === true ? 'success' : 'unknown')
    if (!result?.expires_in || !Number.isInteger(result.expires_in)
      || (action !== 'verify' && !Number.isInteger(result.resend_after))) {
      throw new ApiError('未能确认验证状态，请重新申请。', 0, 'invalid_response')
    }
    now.value = Date.now()
    expiresAt.value = now.value + result.expires_in * 1000
    resendAt.value = now.value + (result.resend_after || 0) * 1000
    step.value = action === 'verify' ? 'complete' : 'verify'
    focusField()
  } catch (cause) {
    if (controller.signal.aborted) return
    // 改密响应丢失时不能重放请求，也不能假定密码已更新。
    if (action === 'complete' && isUnknownResult(cause)) return emit('back', username, 'unknown')
    if (action === 'cancel') return restart('未能确认取消结果，验证将在到期后自动失效。可返回登录。')
    if (cause instanceof ApiError && cause.code === 'reset_expired') return restart(cause.message)
    if (cause instanceof ApiError && cause.code === 'code_expired') expiresAt.value = 0
    if (action === 'resend' && cause instanceof ApiError && cause.retryAfter > 0) {
      resendAt.value = Date.now() + cause.retryAfter * 1000
    }
    error.value = errorText(cause)
    focusField()
  } finally {
    pending.value = null
  }
}
</script>

<template>
  <div class="cert-login-heading">
    <h1>{{ steps[step].title }}</h1>
    <p>{{ steps[step].hint }}</p>
  </div>
  <NoticeBar v-if="error" type="error">{{ error }}</NoticeBar>
  <AForm :key="step" :model="form" layout="vertical" class="cert-login-form" :required-mark="false" @finish="run(step)">
    <AFormItem v-if="step === 'start'" label="管理员账号" html-for="reset-username" name="username">
      <AInput id="reset-username" v-model:value="form.username" name="username" :maxlength="64" autocomplete="username" autofocus :disabled="busy" size="large">
        <template #prefix><AppIcon name="account" /></template>
      </AInput>
    </AFormItem>
    <template v-else-if="step === 'verify'">
      <AFormItem label="邮箱验证码" html-for="reset-code" name="code">
        <AInput id="reset-code" v-model:value="form.code" name="code" :maxlength="6" inputmode="numeric" autocomplete="one-time-code" :disabled="busy || !remaining" size="large">
          <template #prefix><AppIcon name="notifications" /></template>
        </AInput>
      </AFormItem>
      <p class="cert-login-countdown cert-reset-countdown" role="timer">
        <AppIcon name="renewal" />
        <span v-if="remaining">验证码有效时间还剩 <strong>{{ countdown }}</strong></span>
        <span v-else>验证码已过期，请重新发送。</span>
      </p>
    </template>
    <template v-else>
      <AFormItem label="新密码" html-for="reset-password" name="password">
        <AInputPassword id="reset-password" v-model:value="form.password" name="password" autocomplete="new-password" :disabled="busy" size="large">
          <template #prefix><AppIcon name="security" /></template>
        </AInputPassword>
      </AFormItem>
      <AFormItem label="确认新密码" html-for="reset-confirm" name="confirm">
        <AInputPassword id="reset-confirm" v-model:value="form.confirm" name="confirm" autocomplete="new-password" :disabled="busy" size="large">
          <template #prefix><AppIcon name="security" /></template>
        </AInputPassword>
      </AFormItem>
    </template>
    <AButton type="primary" html-type="submit" size="large" block :loading="pending === step" :disabled="busy || (step === 'verify' && !remaining)">
      {{ steps[step].submit }}
    </AButton>
    <div class="cert-login-secondary cert-reset-secondary">
      <AButton v-if="step === 'verify'" :loading="pending === 'resend'" :disabled="busy || resendAfter > 0" @click="run('resend')">
        {{ resendAfter ? `${resendAfter} 秒后可重新发送` : '重新发送验证码' }}
      </AButton>
      <AButton type="link" :disabled="busy" :loading="pending === 'cancel'" @click="run('cancel')">返回登录</AButton>
    </div>
  </AForm>
</template>
