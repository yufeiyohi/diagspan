<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue';
import { ElAlert, ElButton } from 'element-plus';
import BrandMark from './BrandMark.vue';
import IconSvg from './IconSvg.vue';
import type { I18nInstance, MessageKey } from '../i18n/messages';
import type { LoginProvider } from '../types/api';

const props = defineProps<{
  i18n: I18nInstance;
  isDark: boolean;
  loading: boolean;
  errorKey: MessageKey | null;
}>();

const emit = defineEmits<{
  (e: 'submit', payload: { username: string; password: string; provider: LoginProvider }): void;
  (e: 'toggle-locale'): void;
  (e: 'toggle-theme'): void;
}>();

const provider = ref<LoginProvider>('ldap');
const username = ref('');
const password = ref('');

function handleSubmit() {
  const trimmedUsername = username.value.trim();
  if (!trimmedUsername || !password.value || props.loading) {
    return;
  }
  const secret = password.value;
  password.value = '';
  emit('submit', {
    username: trimmedUsername,
    password: secret,
    provider: provider.value
  });
}

onBeforeUnmount(() => {
  password.value = '';
});
</script>

<template>
  <main class="login" data-testid="login-view">
    <section class="poster" aria-hidden="false">
      <BrandMark :i18n="i18n" :subtitle="i18n.t('brandSubtitle')" />
      <div>
        <div class="mono">{{ i18n.t('brandTagline') }}</div>
        <h1>
          {{ i18n.t('posterHeadlineLine1') }}<br />
          {{ i18n.t('posterHeadlineLine2') }}
        </h1>
        <p>{{ i18n.t('posterDesc') }}</p>
        <svg viewBox="0 0 500 205" class="art" aria-hidden="true">
          <defs>
            <pattern id="ds-dots" width="16" height="16" patternUnits="userSpaceOnUse">
              <circle cx="2" cy="2" r="1" fill="#587da7" />
            </pattern>
          </defs>
          <rect width="500" height="200" fill="url(#ds-dots)" opacity="0.65" />
          <g stroke="#679ed9" stroke-width="1.6" fill="none">
            <path
              d="M48 26H130L196 101H300L365 26H454 M48 174H130L196 101H300L365 174H454 M48 101H454"
            />
            <rect x="202" y="54" width="96" height="94" rx="29" fill="#145fd6" stroke="#68caff" />
            <path
              d="M219 100h16l9-19 13 40 9-21h15"
              stroke="#fff"
              stroke-width="5"
              stroke-linejoin="round"
              stroke-linecap="round"
            />
            <circle cx="48" cy="26" r="15" fill="#143660" />
            <circle cx="48" cy="26" r="5" fill="#6cabff" stroke="none" />
            <circle cx="454" cy="26" r="15" fill="#143660" />
            <circle cx="454" cy="26" r="5" fill="#6cabff" stroke="none" />
            <circle cx="48" cy="101" r="15" fill="#143660" />
            <circle cx="48" cy="101" r="5" fill="#64e0c2" stroke="none" />
            <circle cx="454" cy="101" r="15" fill="#143660" />
            <circle cx="454" cy="101" r="5" fill="#64e0c2" stroke="none" />
            <circle cx="48" cy="174" r="15" fill="#143660" />
            <circle cx="48" cy="174" r="5" fill="#6cabff" stroke="none" />
            <circle cx="454" cy="174" r="15" fill="#143660" />
            <circle cx="454" cy="174" r="5" fill="#6cabff" stroke="none" />
          </g>
        </svg>
      </div>
      <p class="mono">{{ i18n.t('posterFooter') }}</p>
    </section>

    <section class="loginform">
      <BrandMark :i18n="i18n" :subtitle="i18n.t('brandSubtitle')" />

      <div class="between">
        <div>
          <h1>{{ i18n.t('signInTitle') }}</h1>
          <div class="sub">{{ i18n.t('signInSubtitle') }}</div>
        </div>
        <div class="row">
          <button
            type="button"
            class="ds-icon-btn"
            data-testid="toggle-lang-btn"
            :aria-label="i18n.t('switchLanguageAria')"
            @click="emit('toggle-locale')"
          >
            <IconSvg name="globe" :size="17" />
            <span>{{ i18n.t('switchLanguage') }}</span>
          </button>
          <button
            type="button"
            class="ds-icon-btn"
            data-testid="toggle-theme-btn"
            :aria-label="i18n.t('toggleTheme')"
            @click="emit('toggle-theme')"
          >
            <IconSvg :name="isDark ? 'sun' : 'moon'" :size="17" />
          </button>
        </div>
      </div>

      <ElAlert
        v-if="errorKey"
        type="error"
        :title="i18n.t(errorKey)"
        show-icon
        :closable="false"
        role="alert"
        data-testid="login-error"
      />

      <form class="formgrid" data-testid="login-form" @submit.prevent="handleSubmit">
        <div class="seg" role="tablist" aria-label="Authentication provider">
          <button
            type="button"
            role="tab"
            :aria-selected="provider === 'ldap'"
            :class="{ on: provider === 'ldap' }"
            data-testid="provider-ldap"
            @click="provider = 'ldap'"
          >
            {{ i18n.t('providerLdap') }}
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="provider === 'local'"
            :class="{ on: provider === 'local' }"
            data-testid="provider-local"
            @click="provider = 'local'"
          >
            {{ i18n.t('providerLocal') }}
          </button>
        </div>

        <label class="label">
          <span>{{ i18n.t('usernameLabel') }}</span>
          <input
            v-model="username"
            class="field-input"
            type="text"
            name="username"
            autocomplete="username"
            required
            :disabled="loading"
            :placeholder="i18n.t('usernamePlaceholder')"
            data-testid="login-username"
          />
        </label>

        <label class="label">
          <span>{{ i18n.t('passwordLabel') }}</span>
          <input
            v-model="password"
            class="field-input"
            type="password"
            name="password"
            autocomplete="current-password"
            required
            :disabled="loading"
            :placeholder="i18n.t('passwordPlaceholder')"
            data-testid="login-password"
          />
        </label>

        <div class="note" :class="{ sand: provider === 'local' }">
          <IconSvg name="info" :size="16" />
          <span>{{ provider === 'ldap' ? i18n.t('ldapNote') : i18n.t('localNote') }}</span>
        </div>

        <ElButton
          type="primary"
          native-type="submit"
          size="large"
          :loading="loading"
          :disabled="loading || !username.trim() || !password"
          data-testid="login-submit"
        >
          {{ loading ? i18n.t('signingIn') : i18n.t('signInSubmit') }}
        </ElButton>
      </form>
    </section>
  </main>
</template>
