<template>
  <div class="card p-6">
    <h2 class="text-lg font-medium text-gray-900 dark:text-white">{{ t('profile.accountManagedElsewhere.title') }}</h2>
    <p class="mt-2 text-sm text-gray-600 dark:text-dark-300">
      {{ t('profile.accountManagedElsewhere.body') }}
    </p>
    <a class="btn btn-secondary mt-4 inline-flex" :href="platformAccountUrl" target="_blank" rel="noopener noreferrer">
      {{ t('profile.accountManagedElsewhere.action') }}
    </a>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { useAppStore } from '@/stores/app'

// 邮箱与密码由平台账号管理（OIDC 身份提供方）；sub2api 不保存也不修改它们。
const { t } = useI18n()
const appStore = useAppStore()
const platformAccountUrl = computed(() => appStore.cachedPublicSettings?.platform_account_url ?? '')
</script>
