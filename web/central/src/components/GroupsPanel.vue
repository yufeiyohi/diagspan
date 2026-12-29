<script setup lang="ts">
import { computed } from 'vue';
import { ElAlert } from 'element-plus';
import IconSvg from './IconSvg.vue';
import type { I18nInstance } from '../i18n/messages';
import type { CentralStore } from '../state/useCentralStore';
import type { DeviceGroup } from '../types/api';
import { isAdminRole } from '../utils/format';

const props = defineProps<{
  store: CentralStore;
  i18n: I18nInstance;
}>();

const emit = defineEmits<{
  (e: 'create'): void;
  (e: 'edit', group: DeviceGroup): void;
  (e: 'delete', group: DeviceGroup): void;
}>();

const isAdmin = computed(() =>
  props.store.user.value ? isAdminRole(props.store.user.value.role) : false
);
</script>

<template>
  <section class="stack" data-testid="groups-view">
    <ElAlert
      v-if="store.groupsErrorKey.value"
      type="error"
      :title="i18n.t(store.groupsErrorKey.value)"
      show-icon
      :closable="false"
      data-testid="groups-error"
    >
      <template #default>
        <button
          type="button"
          class="ds-btn sm"
          style="margin-top: 8px"
          @click="store.refreshGroups()"
        >
          {{ i18n.t('retry') }}
        </button>
      </template>
    </ElAlert>

    <div class="box">
      <div class="head">
        <div>
          <h2>{{ i18n.t('groupsHeading') }}</h2>
          <small>{{ isAdmin ? i18n.t('groupsSub') : i18n.t('groupsSubScoped') }}</small>
        </div>
        <div class="row wrap">
          <span class="chip info">{{ store.deviceGroups.value.length }}</span>
          <button
            type="button"
            class="ds-btn sm"
            :disabled="store.groupsLoading.value"
            data-testid="groups-refresh-btn"
            @click="store.refreshGroups()"
          >
            <IconSvg name="refresh" :size="14" />
            <span>{{ store.groupsLoading.value ? i18n.t('refreshing') : i18n.t('refresh') }}</span>
          </button>
          <button
            v-if="isAdmin"
            type="button"
            class="ds-btn primary sm"
            data-testid="groups-create-btn"
            @click="emit('create')"
          >
            <IconSvg name="plus" :size="14" />
            <span>{{ i18n.t('createGroupAction') }}</span>
          </button>
        </div>
      </div>

      <div v-if="store.groupsLoading.value && !store.groupsLoaded.value" class="empty-state">
        <span>{{ i18n.t('loadingData') }}</span>
      </div>

      <div v-else-if="store.deviceGroups.value.length > 0" class="groups-grid pad">
        <article
          v-for="group in store.deviceGroups.value"
          :key="group.id"
          class="box card"
          :data-testid="`group-card-${group.id}`"
        >
          <div class="between wrap">
            <div>
              <strong>{{ group.name }}</strong>
              <small class="mono">{{ group.id }}</small>
            </div>
            <div v-if="isAdmin" class="row" style="gap: 6px">
              <button
                type="button"
                class="ds-btn sm"
                :data-testid="`group-edit-btn-${group.id}`"
                @click="emit('edit', group)"
              >
                {{ i18n.t('editGroupAction') }}
              </button>
              <button
                type="button"
                class="ds-btn danger sm"
                :data-testid="`group-delete-btn-${group.id}`"
                @click="emit('delete', group)"
              >
                {{ i18n.t('deleteGroupAction') }}
              </button>
            </div>
          </div>

          <template v-if="isAdmin">
            <div :data-testid="`group-cidrs-${group.id}`">
              <small>{{ i18n.t('groupCidrsLabel') }}</small>
              <div v-if="group.cidrs.length > 0" class="tag-list">
                <span v-for="cidr in group.cidrs" :key="cidr" class="chip mono">
                  {{ cidr }}
                </span>
              </div>
              <small v-else class="tiny">{{ i18n.t('noCidrsConfigured') }}</small>
            </div>

            <div :data-testid="`group-dns-${group.id}`">
              <small>{{ i18n.t('groupDnsLabel') }}</small>
              <ul v-if="group.adGroupDns.length > 0" class="dn-list">
                <li v-for="dn in group.adGroupDns" :key="dn" class="mono">
                  {{ dn }}
                </li>
              </ul>
              <small v-else class="tiny">{{ i18n.t('noDnsConfigured') }}</small>
            </div>
          </template>
        </article>
      </div>

      <div v-else class="empty-state" data-testid="groups-empty">
        <IconSvg name="group" :size="24" />
        <strong>{{ i18n.t('noGroupsTitle') }}</strong>
        <span class="sub">
          {{ isAdmin ? i18n.t('noGroupsSubAdmin') : i18n.t('noGroupsSubScoped') }}
        </span>
      </div>
    </div>
  </section>
</template>
