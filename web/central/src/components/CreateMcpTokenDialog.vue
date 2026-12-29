<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { ElAlert, ElButton, ElCheckbox, ElDialog } from 'element-plus';
import type { I18nInstance, MessageKey } from '../i18n/messages';
import type { CreateMcpTokenRequest, McpScope, UserRole } from '../types/api';

const props = defineProps<{
  open: boolean;
  role: UserRole;
  allowHistory: boolean;
  i18n: I18nInstance;
  submitting: boolean;
  errorKey: MessageKey | null;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'submit', payload: CreateMcpTokenRequest): void;
}>();

const name = ref('');
const expiresInDays = ref('30');
const scopeRefresh = ref(false);
const scopeConnectivity = ref(false);
const scopeHistory = ref(false);
const validationError = ref(false);

const isViewer = computed(() => props.role === 'viewer');

watch(
  () => props.open,
  (isOpen) => {
    name.value = '';
    expiresInDays.value = '30';
    scopeRefresh.value = false;
    scopeConnectivity.value = false;
    scopeHistory.value = false;
    validationError.value = false;
    if (!isOpen) return;
  },
  { immediate: true }
);

const visible = computed({
  get: () => props.open,
  set: (val: boolean) => {
    if (!val && !props.submitting) {
      emit('close');
    }
  }
});

const parsedDays = computed(() => {
  const num = Number(expiresInDays.value);
  return Number.isInteger(num) ? num : NaN;
});

const isValid = computed(() => {
  const trimmed = name.value.trim();
  if (trimmed.length < 1 || trimmed.length > 64) return false;
  if (!Number.isInteger(parsedDays.value) || parsedDays.value < 1 || parsedDays.value > 365) {
    return false;
  }
  return true;
});

function handleSubmit() {
  if (!isValid.value || props.submitting) {
    validationError.value = !isValid.value;
    return;
  }
  validationError.value = false;
  const scopes: McpScope[] = ['read'];
  if (!isViewer.value && scopeRefresh.value) scopes.push('refresh');
  if (!isViewer.value && scopeConnectivity.value) scopes.push('connectivity');
  if (props.allowHistory && scopeHistory.value) scopes.push('history');
  emit('submit', {
    name: name.value.trim(),
    expiresInDays: parsedDays.value,
    scopes
  });
}
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="i18n.t('mcpCreateDialogTitle')"
    width="520px"
    destroy-on-close
    append-to-body
    :close-on-click-modal="!submitting"
    :close-on-press-escape="!submitting"
  >
    <form class="formgrid" data-testid="mcp-create-dialog" @submit.prevent="handleSubmit">
      <ElAlert
        v-if="validationError"
        type="warning"
        :title="i18n.t('mcpCreateValidationError')"
        show-icon
        :closable="false"
      />

      <ElAlert
        v-if="errorKey"
        type="error"
        :title="i18n.t(errorKey)"
        show-icon
        :closable="false"
        role="alert"
        data-testid="mcp-create-error"
      />

      <label class="label">
        <span>{{ i18n.t('mcpTokenNameLabel') }}</span>
        <input
          v-model="name"
          class="field-input"
          type="text"
          required
          maxlength="64"
          autocomplete="off"
          :disabled="submitting"
          :placeholder="i18n.t('mcpTokenNamePlaceholder')"
          data-testid="mcp-token-name-input"
        />
      </label>

      <label class="label">
        <span>{{ i18n.t('mcpTokenDaysLabel') }}</span>
        <input
          v-model="expiresInDays"
          class="field-input"
          type="number"
          min="1"
          max="365"
          step="1"
          required
          :disabled="submitting"
          data-testid="mcp-token-days-input"
        />
      </label>

      <div class="label">
        <span>{{ i18n.t('mcpTokenScopesLabel') }}</span>
        <div class="stack" style="gap: 8px; margin-top: 4px">
          <ElCheckbox :model-value="true" disabled data-testid="mcp-scope-read">
            {{ i18n.t('mcpScopeReadLabel') }}
          </ElCheckbox>

          <ElCheckbox
            v-if="!isViewer"
            v-model="scopeRefresh"
            :disabled="submitting"
            data-testid="mcp-scope-refresh"
          >
            {{ i18n.t('mcpScopeRefreshLabel') }}
          </ElCheckbox>

          <ElCheckbox
            v-if="!isViewer"
            v-model="scopeConnectivity"
            :disabled="submitting"
            data-testid="mcp-scope-connectivity"
          >
            {{ i18n.t('mcpScopeConnectivityLabel') }}
          </ElCheckbox>

          <ElCheckbox
            v-model="scopeHistory"
            :disabled="submitting || !allowHistory"
            data-testid="mcp-scope-history"
          >
            {{ i18n.t('mcpScopeHistoryLabel') }}
          </ElCheckbox>
          <small v-if="!allowHistory">{{ i18n.t('mcpScopeHistoryDisabledHint') }}</small>
        </div>
      </div>
    </form>

    <template #footer>
      <div class="row" style="justify-content: flex-end">
        <ElButton :disabled="submitting" @click="emit('close')">
          {{ i18n.t('cancelAction') }}
        </ElButton>
        <ElButton
          type="primary"
          :loading="submitting"
          :disabled="!isValid || submitting"
          data-testid="mcp-create-submit-btn"
          @click="handleSubmit"
        >
          {{ i18n.t('mcpCreateSubmitAction') }}
        </ElButton>
      </div>
    </template>
  </ElDialog>
</template>
