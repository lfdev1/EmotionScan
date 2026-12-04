/**
 * ============================================================================
 * KARAOKEONLINE — MÓDULO DE AUTENTICAÇÃO, CRIPTOGRAFIA E SYNC GITHUB (auth.js)
 * ============================================================================
 * - Derivação de senha com PBKDF2 (SHA-256, 100.000 iterações)
 * - Criptografia de dados da conta com AES-GCM 256-bit (Web Crypto API)
 * - Persistência local + gravação direta do arquivo criptografado no GitHub
 * ============================================================================
 */

'use strict';

class KaraokeAuthVault {
  constructor() {
    this.LOCAL_VAULT_KEY = 'karaoke_encrypted_vault_v2';
    this.SESSION_KEY = 'karaoke_active_session_v2';
    this.GITHUB_CFG_KEY = 'karaoke_github_sync_cfg_v2';
    this.encoder = new TextEncoder();
    this.decoder = new TextDecoder();
  }

  /* ------------------------------------------------------------------------
     UTILITÁRIOS BASE64 E CRIPTOGRAFIA (WEB CRYPTO API)
     ------------------------------------------------------------------------ */

  bufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  base64ToBuffer(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  async hashPassword(password, saltBase64) {
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      this.encoder.encode(password),
      { name: 'PBKDF2' },
      false,
      ['deriveBits', 'deriveKey']
    );

    const saltBuffer = this.base64ToBuffer(saltBase64);
    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: saltBuffer,
        iterations: 100000,
        hash: 'SHA-256'
      },
      keyMaterial,
      256
    );

    return this.bufferToBase64(derivedBits);
  }

  async deriveAesKey(password, saltBase64) {
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      this.encoder.encode(password),
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );

    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: this.base64ToBuffer(saltBase64),
        iterations: 100000,
        hash: 'SHA-256'
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async encryptSongs(songsArray, password, saltBase64) {
    const aesKey = await this.deriveAesKey(password, saltBase64);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plaintext = this.encoder.encode(JSON.stringify(songsArray));

    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      plaintext
    );

    return {
      iv: this.bufferToBase64(iv.buffer),
      ciphertext: this.bufferToBase64(ciphertext)
    };
  }

  async decryptSongs(encryptedPayload, password, saltBase64) {
    const aesKey = await this.deriveAesKey(password, saltBase64);
    const decryptedBuffer = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: new Uint8Array(this.base64ToBuffer(encryptedPayload.iv))
      },
      aesKey,
      this.base64ToBuffer(encryptedPayload.ciphertext)
    );

    return JSON.parse(this.decoder.decode(decryptedBuffer));
  }

  /* ------------------------------------------------------------------------
     GERENCIAMENTO DO COFRE (LOCAL + REPOSITÓRIO GITHUB)
     ------------------------------------------------------------------------ */

  getLocalVault() {
    try {
      const raw = localStorage.getItem(this.LOCAL_VAULT_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed.users === 'object') return parsed;
      }
    } catch (e) {
      console.warn('[Vault] Erro ao ler cofre local:', e);
    }
    return {
      version: '2.0',
      updatedAt: new Date().toISOString(),
      users: {}
    };
  }

  saveLocalVault(vault) {
    vault.updatedAt = new Date().toISOString();
    localStorage.setItem(this.LOCAL_VAULT_KEY, JSON.stringify(vault));
  }

  getGitHubConfig() {
    try {
      return JSON.parse(localStorage.getItem(this.GITHUB_CFG_KEY) || 'null');
    } catch {
      return null;
    }
  }

  saveGitHubConfig(cfg) {
    if (!cfg || !cfg.owner || !cfg.repo || !cfg.token) {
      localStorage.removeItem(this.GITHUB_CFG_KEY);
      return;
    }
    localStorage.setItem(
      this.GITHUB_CFG_KEY,
      JSON.stringify({
        owner: cfg.owner.trim(),
        repo: cfg.repo.trim(),
        path: (cfg.path || 'usuarios_karaoke.json').trim(),
        token: cfg.token.trim()
      })
    );
  }

  /**
   * Tenta carregar o cofre criptografado direto do repositório GitHub
   * (funciona mesmo sem token se o repositório for público)
   */
  async pullVaultFromRepository(owner = 'lfdev1', repo = 'karaokeonline', path = 'usuarios_karaoke.json') {
    const cfg = this.getGitHubConfig();
    const targetOwner = cfg?.owner || owner;
    const targetRepo = cfg?.repo || repo;
    const targetPath = cfg?.path || path;

    try {
      const url = `https://raw.githubusercontent.com/${targetOwner}/${targetRepo}/main/${targetPath}?t=${Date.now()}`;
      const res = await fetch(url);
      if (!res.ok) return null;

      const remoteVault = await res.json();
      if (remoteVault && typeof remoteVault.users === 'object') {
        const localVault = this.getLocalVault();
        // Mescla usuários remotos e locais mantendo a versão mais recente de cada conta
        const mergedUsers = { ...remoteVault.users, ...localVault.users };
        const mergedVault = {
          version: '2.0',
          updatedAt: new Date().toISOString(),
          users: mergedUsers
        };
        this.saveLocalVault(mergedVault);
        return mergedVault;
      }
    } catch (err) {
      console.warn('[Vault] Arquivo remoto ainda não encontrado no repositório:', err);
    }
    return null;
  }

  /**
   * Grava o arquivo JSON criptografado diretamente no repositório GitHub via API
   */
  async pushVaultToGitHub(vault) {
    const cfg = this.getGitHubConfig();
    if (!cfg || !cfg.token) {
      return { synced: false, reason: 'NO_TOKEN' };
    }

    const apiUrl = `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/contents/${cfg.path}`;
    const headers = {
      Authorization: `Bearer ${cfg.token}`,
      Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json'
    };

    try {
      // 1. Verifica se o arquivo já existe para obter o SHA atual
      let sha = undefined;
      const checkRes = await fetch(apiUrl, { headers });
      if (checkRes.ok) {
        const existingFile = await checkRes.json();
        sha = existingFile.sha;
      }

      // 2. Codifica o JSON formatado em Base64 UTF-8
      const jsonString = JSON.stringify(vault, null, 2);
      const utf8Bytes = this.encoder.encode(jsonString);
      const contentBase64 = this.bufferToBase64(utf8Bytes.buffer);

      // 3. Faz o commit do arquivo criptografado no repositório
      const putRes = await fetch(apiUrl, {
        method: 'PUT',
        headers,
        body: JSON.stringify({
          message: `chore(auth): atualiza cofre criptografado (${new Date().toISOString()})`,
          content: contentBase64,
          ...(sha ? { sha } : {})
        })
      });

      if (!putRes.ok) {
        const errData = await putRes.json().catch(() => ({}));
        throw new Error(errData.message || `HTTP ${putRes.status}`);
      }

      return { synced: true };
    } catch (error) {
      console.error('[Vault] Falha ao sincronizar com GitHub:', error);
      return { synced: false, reason: error.message };
    }
  }

  /* ------------------------------------------------------------------------
     OPERAÇÕES DE CONTA (CRIAR, ENTRAR, SALVAR KARAOKÊS, SAIR)
     ------------------------------------------------------------------------ */

  normalizeUsername(username) {
    return username.trim().toLowerCase().replace(/[^a-z0-9._-]/g, '');
  }

  async registerAccount(rawUsername, password) {
    const username = this.normalizeUsername(rawUsername);
    if (username.length < 3) {
      throw new Error('O usuário deve ter pelo menos 3 caracteres.');
    }
    if (!password || password.length < 4) {
      throw new Error('A senha deve ter pelo menos 4 caracteres.');
    }

    await this.pullVaultFromRepository();
    const vault = this.getLocalVault();

    if (vault.users[username]) {
      throw new Error('Este nome de usuário já existe.');
    }

    const saltBytes = crypto.getRandomValues(new Uint8Array(16));
    const saltBase64 = this.bufferToBase64(saltBytes.buffer);
    const passwordHash = await this.hashPassword(password, saltBase64);
    const encryptedData = await this.encryptSongs([], password, saltBase64);

    vault.users[username] = {
      username,
      salt: saltBase64,
      passwordHash,
      encryptedData,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    this.saveLocalVault(vault);
    const syncResult = await this.pushVaultToGitHub(vault);

    sessionStorage.setItem(
      this.SESSION_KEY,
      JSON.stringify({ username, password })
    );

    return { username, songs: [], syncResult };
  }

  async loginAccount(rawUsername, password) {
    const username = this.normalizeUsername(rawUsername);
    await this.pullVaultFromRepository();
    const vault = this.getLocalVault();
    const record = vault.users[username];

    if (!record) {
      throw new Error('Usuário não encontrado.');
    }

    const candidateHash = await this.hashPassword(password, record.salt);
    if (candidateHash !== record.passwordHash) {
      throw new Error('Senha incorreta.');
    }

    const songs = await this.decryptSongs(record.encryptedData, password, record.salt);

    sessionStorage.setItem(
      this.SESSION_KEY,
      JSON.stringify({ username, password })
    );

    return { username, songs };
  }

  async restoreSession() {
    try {
      const rawSession = sessionStorage.getItem(this.SESSION_KEY);
      if (!rawSession) return null;
      const { username, password } = JSON.parse(rawSession);
      return await this.loginAccount(username, password);
    } catch {
      sessionStorage.removeItem(this.SESSION_KEY);
      return null;
    }
  }

  async saveUserSongs(songsArray) {
    const rawSession = sessionStorage.getItem(this.SESSION_KEY);
    if (!rawSession) return { saved: false };

    const { username, password } = JSON.parse(rawSession);
    const vault = this.getLocalVault();
    const record = vault.users[username];
    if (!record) return { saved: false };

    record.encryptedData = await this.encryptSongs(songsArray, password, record.salt);
    record.updatedAt = new Date().toISOString();

    this.saveLocalVault(vault);
    const syncResult = await this.pushVaultToGitHub(vault);

    return { saved: true, syncResult };
  }

  logout() {
    sessionStorage.removeItem(this.SESSION_KEY);
  }

  downloadEncryptedVaultFile() {
    const vault = this.getLocalVault();
    const blob = new Blob([JSON.stringify(vault, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'usuarios_karaoke.json';
    a.click();
  }
}

window.karaokeVault = new KaraokeAuthVault();
