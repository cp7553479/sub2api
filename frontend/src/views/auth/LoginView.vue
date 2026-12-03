<template>
  <AuthLayout>
    <div class="space-y-6">
      <div class="text-center">
        <h2 class="text-2xl font-bold text-gray-900 dark:text-white">{{ t('auth.welcomeBack') }}</h2>
        <p class="mt-2 text-sm text-gray-500 dark:text-dark-400">{{ t('auth.oidc.intro') }}</p>
      </div>
      <LoginAgreementPrompt
        v-if="agreement.enabled.value"
        :accepted="agreement.accepted.value"
        :documents="agreement.documents.value"
        :mode="agreement.mode.value"
        :updated-at="agreement.updatedAt.value"
        :visible="agreement.visible.value"
        @accept="agreement.accept"
        @reject="agreement.reject"
        @open="agreement.visible.value = true"
      />
      <p v-if="route.query.error === 'oidc_denied'" class="text-sm text-amber-600 dark:text-amber-400" role="alert">{{ t('auth.oidc.denied') }}</p>
      <p v-else-if="route.query.error === 'oidc_failed'" class="text-sm text-red-600 dark:text-red-400" role="alert">{{ t('auth.oidc.failed') }}</p>
      <button class="btn btn-primary w-full" type="button" :disabled="loading || !agreement.canSubmit.value" @click="handleLogin">
        {{ loading ? t('auth.oidc.redirecting') : t('auth.oidc.signInWithPlatform') }}
      </button>
    </div>
  </AuthLayout>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute } from 'vue-router'
import { AuthLayout } from '@/components/layout'
import { useAuthStore, useAppStore } from '@/stores'
import { extractApiErrorMessage } from '@/utils/apiError'
import LoginAgreementPrompt from '@/components/auth/LoginAgreementPrompt.vue'
import { useLoginAgreement } from '@/composables/useLoginAgreement'

// 登录的唯一入口是平台 OIDC：这里不收集邮箱或密码，只把浏览器带到平台授权页。
const { t } = useI18n()
const route = useRoute()
const auth = useAuthStore()
const app = useAppStore()
const loading = ref(false)
const agreement = useLoginAgreement()

async function handleLogin() {
  if (!agreement.canSubmit.value) return
  loading.value = true
  try {
    await auth.startLogin()
    // 成功后浏览器已跳转到平台授权页，保持按钮禁用避免重复触发
  } catch (error) {
    app.showError(extractApiErrorMessage(error, t('auth.oidc.startFailed')))
    loading.value = false
  }
}
</script>
