<template>
  <AuthLayout>
    <div class="space-y-6 text-center">
      <h2 class="text-2xl font-bold text-gray-900 dark:text-white">{{ t('auth.oidc.completing') }}</h2>
      <p class="text-sm text-gray-500 dark:text-dark-400" role="status">{{ message }}</p>
    </div>
  </AuthLayout>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import { AuthLayout } from '@/components/layout'
import { useAuthStore } from '@/stores'
import { extractApiErrorMessage } from '@/utils/apiError'

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const message = ref(t('auth.oidc.exchanging'))

// 平台回调后浏览器带一次性中间码来到这里；用它换取 sub2api 本地会话。
onMounted(async () => {
  const code = route.query.code
  try {
    if (typeof code !== 'string' || !code) throw new Error(t('auth.oidc.failed'))
    await auth.completeLogin(code)
    const redirect = route.query.redirect
    const destination = typeof redirect === 'string' && redirect.startsWith('/') && !redirect.startsWith('//')
      ? redirect : auth.isAdmin ? '/admin/dashboard' : '/dashboard'
    await router.replace(destination)
  } catch (error) {
    message.value = extractApiErrorMessage(error, t('auth.oidc.failed'))
    await router.replace({ path: '/login', query: { error: 'oidc_failed' } })
  }
})
</script>
