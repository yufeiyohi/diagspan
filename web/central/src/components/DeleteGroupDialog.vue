<script setup lang="ts">
import { computed } from 'vue';
import { ElAlert, ElButton, ElDialog } from 'element-plus';
import type { I18nInstance, MessageKey } from '../i18n/messages';
import type { DeviceGroup } from '../types/api';

const props = defineProps<{
  group: DeviceGroup | null;
  i18n: I18nInstance;
  submitting: boolean;
  errorKey: MessageKey | null;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'confirm', groupId: string): void;
}>();

const visible = computed({
  get: () => props.group !== null,
  set: (val: boolean) => {
    if (!val && !props.submitting) {
      emit('close');
    }
  }
});

function handleConfirm() {
  if (props.group && !props.submitting) {
    emit('confirm', props.group.id);
  }
}
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="i18n.t('groupDeleteTitle')"
    width="460px"
    destroy-on-close
    append-to-body
    :close-on-click-modal="!submitting"
    :close-on-press-escape="!submitting"
  >
    <div v-if="group" class="formgrid" data-testid="delete-group-dialog">
      <div>
        <strong>{{ group.name }}</strong>
        <small class="mono">{{ group.id }}</small>
      </div>

      <ElAlert
        type="warning"
        :title="i18n.t('groupDeleteWarning')"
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
        data-testid="delete-group-error"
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
          :disabled="submitting || !group"
          data-testid="delete-group-confirm-btn"
          @click="handleConfirm"
        >
          {{ i18n.t('groupDeleteConfirm') }}
        </ElButton>
      </div>
    </template>
  </ElDialog>
</template>
