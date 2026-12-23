<template>
  <div>
    <h3>{{ $t('settings.tokens.heading') }}</h3>
    <div class="card mt-3 mb-3">
      <div class="card-body">
        <p class="form-text mt-0">{{ $t('settings.tokens.help') }}</p>
        <div class="table-responsive">
          <table class="table table-striped">
            <thead>
            <tr>
              <th>{{ $t('common.colName') }}</th>
              <th>{{ $t('settings.tokens.colUser') }}</th>
              <th>{{ $t('settings.tokens.colExpires') }}</th>
              <th>{{ $t('settings.tokens.colLastUsed') }}</th>
              <th>{{ $t('common.actions') }}</th>
            </tr>
            </thead>
            <tbody>
            <tr v-for="token in tokenStore.tokens" :key="token.id">
              <td :id="'TokenName-' + token.id">{{ token.name }}</td>
              <td :id="'TokenUser-' + token.id">{{ userStore.idToName(token.user_id) }}</td>
              <td :id="'TokenExpires-' + token.id">
                {{ new Date(token.expires_on).toLocaleDateString() }}
                <span v-if="token.expires_on <= Date.now()" class="badge bg-danger">{{ $t('settings.tokens.expired') }}</span>
              </td>
              <td :id="'TokenLastUsed-' + token.id">
                {{ token.last_used_on !== null ? new Date(token.last_used_on).toLocaleString() : $t('settings.tokens.neverUsed') }}
              </td>
              <td>
                <button
                    :id="'DeleteTokenButton-' + token.id"
                    type="button"
                    class="btn btn-danger btn-sm"
                    @click="tokenToDelete = token"
                >
                  {{ $t('common.delete') }}
                </button>
              </td>
            </tr>
            <tr v-if="tokenStore.tokens.length === 0">
              <td colspan="5" class="text-center text-muted">{{ $t('settings.tokens.noTokens') }}</td>
            </tr>
            </tbody>
          </table>
        </div>
        <button id="CreateTokenButton" type="button" class="btn btn-primary" @click="openCreateModal">
          {{ $t('settings.tokens.create') }}
        </button>
        <div v-if="tokenStore.error && !isCreateModalVisible" class="alert alert-danger mt-3 mb-0">{{ tokenStore.error }}</div>
      </div>
    </div>

    <!-- Create Modal -->
    <div
        v-if="isCreateModalVisible"
        class="modal show d-block"
        tabindex="-1"
        style="background: rgba(0, 0, 0, 0.5)"
    >
      <div class="modal-dialog">
        <form class="modal-content" @submit.prevent="createToken">
          <div class="modal-header">
            <h5 class="modal-title">{{ $t('settings.tokens.create') }}</h5>
            <button type="button" class="btn-close" @click="isCreateModalVisible = false"></button>
          </div>
          <div class="modal-body">
            <div class="mb-3">
              <label for="tokenName" class="form-label">{{ $t('common.colName') }}</label>
              <input id="tokenName" v-model="createForm.name" type="text" class="form-control" required />
            </div>
            <div class="mb-3">
              <label for="tokenUser" class="form-label">{{ $t('settings.tokens.colUser') }}</label>
              <select id="tokenUser" v-model="createForm.user_id" class="form-select" required>
                <option v-for="user in userStore.users" :key="user.id" :value="user.id">
                  {{ user.name }}{{ user.role === UserRole.Admin ? ` (${$t('settings.tokens.admin')})` : '' }}
                </option>
              </select>
              <div class="form-text">{{ $t('settings.tokens.adminRequired') }}</div>
            </div>
            <div v-if="isAdminSelected" class="alert alert-warning">{{ $t('settings.tokens.adminWarning') }}</div>
            <div class="mb-3">
              <label for="tokenExpires" class="form-label">{{ $t('settings.tokens.colExpires') }}</label>
              <input
                  id="tokenExpires"
                  v-model="createForm.expires"
                  type="date"
                  class="form-control"
                  :min="dateFromToday(0)"
                  :max="dateFromToday(364)"
                  required
              />
              <div class="form-text">{{ $t('settings.tokens.expiresHelp') }}</div>
            </div>
            <div v-if="tokenStore.error" class="alert alert-danger mb-0">{{ tokenStore.error }}</div>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" @click="isCreateModalVisible = false">
              {{ $t('common.cancel') }}
            </button>
            <button
                id="ConfirmCreateTokenButton"
                type="submit"
                class="btn btn-primary"
                :disabled="tokenStore.loading || !createForm.name.trim() || createForm.user_id === undefined || !createForm.expires"
            >
              {{ tokenStore.loading ? $t('common.creating') : $t('settings.tokens.create') }}
            </button>
          </div>
        </form>
      </div>
    </div>

    <!-- Created Token Modal -->
    <div
        v-if="createdToken !== null"
        class="modal show d-block"
        tabindex="-1"
        style="background: rgba(0, 0, 0, 0.5)"
    >
      <div class="modal-dialog modal-lg">
        <div class="modal-content">
          <div class="modal-header">
            <h5 class="modal-title">{{ $t('settings.tokens.createdTitle') }}</h5>
            <button type="button" class="btn-close" @click="createdToken = null"></button>
          </div>
          <div class="modal-body">
            <div class="alert alert-warning">
              <strong>{{ $t('settings.tokens.createdWarning') }}</strong>
            </div>
            <div class="input-group">
              <input
                  id="CreatedToken"
                  type="text"
                  class="form-control font-monospace"
                  :value="createdToken"
                  :aria-label="$t('settings.tokens.createdTitle')"
                  autocomplete="off"
                  readonly
              />
              <button class="btn btn-outline-secondary" type="button" @click="copyToken">
                {{ $t('settings.tokens.copy') }}
              </button>
            </div>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-primary" @click="createdToken = null">
              {{ $t('settings.tokens.close') }}
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- Delete Confirmation Modal -->
    <div
        v-if="tokenToDelete"
        class="modal show d-block"
        tabindex="-1"
        style="background: rgba(0, 0, 0, 0.5)"
    >
      <div class="modal-dialog">
        <div class="modal-content">
          <div class="modal-header">
            <h5 class="modal-title">{{ $t('settings.tokens.deleteTitle') }}</h5>
            <button type="button" class="btn-close" @click="tokenToDelete = null"></button>
          </div>
          <div class="modal-body">
            <p>{{ $t('settings.tokens.deleteConfirm', { name: tokenToDelete.name }) }}</p>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" @click="tokenToDelete = null">
              {{ $t('common.cancel') }}
            </button>
            <button id="ConfirmDeleteTokenButton" type="button" class="btn btn-danger" @click="deleteToken">
              {{ $t('common.delete') }}
            </button>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useApiTokenStore } from '@/stores/tokens';
import { useUserStore } from '@/stores/users';
import type { ApiToken } from '@/types/ApiToken';
import { UserRole } from '@/types/User';

// stores
const tokenStore = useApiTokenStore();
const userStore = useUserStore();

// local state
const isCreateModalVisible = ref(false);
const createForm = reactive<{ name: string; user_id: number | undefined; expires: string }>({
  name: '',
  user_id: undefined,
  expires: '',
});
const createdToken = ref<string | null>(null);
const tokenToDelete = ref<ApiToken | null>(null);

const isAdminSelected = computed(() =>
    userStore.users.find(user => user.id === createForm.user_id)?.role === UserRole.Admin
);

onMounted(async () => {
  await Promise.all([tokenStore.fetchTokens(), userStore.fetchUsers()]);
});

// Local date in the format of a date input
const dateFromToday = (days: number): string => {
  const date = new Date();
  date.setDate(date.getDate() + days);
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
};

const openCreateModal = () => {
  tokenStore.error = null;
  createForm.name = '';
  createForm.user_id = undefined;
  createForm.expires = dateFromToday(90);
  isCreateModalVisible.value = true;
};

const createToken = async () => {
  const response = await tokenStore.createToken({
    name: createForm.name,
    user_id: createForm.user_id!,
    // The token is valid until the end of the chosen day
    expires_on: new Date(`${createForm.expires}T23:59:59`).getTime(),
  });
  if (response) {
    isCreateModalVisible.value = false;
    createdToken.value = response.token;
  }
};

const copyToken = async () => {
  try {
    await navigator.clipboard.writeText(createdToken.value!);
  } catch (err) {
    console.error('Failed to copy to clipboard', err);
  }
};

const deleteToken = async () => {
  if (tokenToDelete.value) {
    await tokenStore.deleteToken(tokenToDelete.value.id);
    tokenToDelete.value = null;
  }
};
</script>
