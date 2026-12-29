<script setup lang="ts">
import { computed } from 'vue';
import { ElAlert, ElButton, ElDialog } from 'element-plus';
import type { I18nInstance, MessageKey } from '../i18n/messages';
import type { McpTokenDto } from '../types/api';

const props = defineProps<{
  token: McpTokenDto | null;
  isAdminAction: boolean;
  i18n: I18nInstance;
  submitting: boolean;
  errorKey: MessageKey | null;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'confirm', payload: { tokenId: string; isAdminAction: boolean }): void;
}>();

const visible = computed({
  get: () => props.token !== null,
  set: (val: boolean) => {
    if (!val && !props.submitting) {
      emit('close');
    }
  }
});

function handleConfirm() {
  if (props.token && !props.submitting) {
    emit('confirm', {
      tokenId: props.token.id,
      isAdminAction: props.isAdminAction
    });
  }
}
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="i18n.t('mcpRevokeDialogTitle')"
    width="480px"
    destroy-on-close
    append-to-body
    :close-on-click-modal="!submitting"
    :close-on-press-escape="!submitting"
  >
    <div v-if="token" class="formgrid" data-testid="revoke-mcp-token-dialog">
      <div class="facts">
        <div class="fact">
          <small>{{ i18n.t('mcpColName') }}</small>
          <strong>{{ token.name }}</strong>
        </div>
        <div class="fact">
          <small>{{ i18n.t('mcpColUser') }}</small>
          <span class="mono">{{ token.username }} ({{ token.provider }})</span>
        </div>
      </div>

      <div>
        <small>{{ i18n.t('adminMcpColTokenId') }}</small>
        <div class="mono readout">{{ token.id }}</div>
      </div>

      <ElAlert
        type="warning"
        :title="i18n.t('mcpRevokeDialogWarning')"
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
        data-testid="revoke-mcp-token-error"
      />
    </div>

    <template #footer>
      <div class="row" style="justify-content: flex-end">
        <ElButton :disabled="submitting" @click="emit('close')">
          {{ i18n.t('cancelAction') }}
        </ElButton>
        <ElButton
          type="danger"
          :loading="submitting"
          :disabled="submitting || !token"
          data-testid="revoke-mcp-token-confirm-btn"
          @click="handleConfirm"
        >
          {{ i18n.t('mcpRevokeConfirmAction') }}
        </ElButton>
      </div>
    </template>
  </ElDialog>
</template>
