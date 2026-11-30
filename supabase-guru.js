// ============================================================================
// KONFIGURASI PUSAT SUPABASE: AUTENTIKASI, DATA GURU & PAUTAN DRIVE - SK MANTIN
// ============================================================================
const SUPABASE_URL = "https://kqazvoakxecweipweeyt.supabase.co";
const SUPABASE_ANON_KEY = "sb_publishable_WrkFIV_2YN_gwFGzDmwCZQ_6mzTeCFC";

// Pilihan: URL Google Apps Script khas untuk muat naik fail/gambar ke Google Drive sahaja (bukan pangkalan data)
window.SEMANES_DRIVE_UPLOAD_URL = "https://script.google.com/macros/s/AKfycbyIviikJjzDv3M21rA3NGI-o992_kUj676IL_Lr0RjAlknKShbMAwThr34hwo-Sbqvkyg/exec";

window.supabaseClient = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);

window.SemanesAuth = {
  getToken() {
    return sessionStorage.getItem("semanes_token") || localStorage.getItem("semanes_token") || null;
  },

  getUser() {
    try {
      const raw = sessionStorage.getItem("semanes_user") || localStorage.getItem("semanes_user");
      return raw ? JSON.parse(raw) : null;
    } catch (e) {
      return null;
    }
  },

  isGPI(user = null) {
    const u = user || this.getUser();
    if (!u || !u.jawatan) return false;
    return u.jawatan.toString().toLowerCase().includes("guru pendidikan islam");
  },

  saveSession(token, user, remember = false) {
    sessionStorage.setItem("semanes_token", token);
    sessionStorage.setItem("semanes_user", JSON.stringify(user));
    localStorage.removeItem("semanes_remembered_user");
    if (remember) {
      localStorage.setItem("semanes_token", token);
      localStorage.setItem("semanes_user", JSON.stringify(user));
    } else {
      localStorage.removeItem("semanes_token");
      localStorage.removeItem("semanes_user");
    }
  },

  clearSession() {
    sessionStorage.removeItem("semanes_token");
    sessionStorage.removeItem("semanes_user");
    localStorage.removeItem("semanes_token");
    localStorage.removeItem("semanes_user");
    localStorage.removeItem("semanes_remembered_user");
  },

  async login(username, password, remember = false) {
    const { data, error } = await window.supabaseClient.rpc("login_guru", {
      p_username: username,
      p_password: password,
      p_remember: remember
    });
    if (error) throw error;
    if (data && data.success) {
      this.saveSession(data.token, data.user, remember);
    }
    return data;
  },

  async verify(requireAdmin = false, loginPath = "./login.html") {
    const token = this.getToken();
    if (!token) {
      this.clearSession();
      window.location.href = loginPath;
      return null;
    }
    try {
      const { data, error } = await window.supabaseClient.rpc("verify_session", { p_token: token });
      if (error || !data || !data.valid) {
        this.clearSession();
        window.location.href = loginPath;
        return null;
      }
      const isRemembered = !!localStorage.getItem("semanes_token");
      this.saveSession(token, data.user, isRemembered);

      if (requireAdmin && (!data.user.peranan || data.user.peranan.toLowerCase() !== "admin")) {
        alert("Akses dinafikan! Halaman ini dikhaskan untuk Admin sahaja.");
        window.location.href = loginPath;
        return null;
      }
      return data.user;
    } catch (e) {
      console.warn("Gagal mengesahkan sesi dengan pelayan:", e);
      return this.getUser();
    }
  },

  async logout(loginPath = "./login.html") {
    const token = this.getToken();
    if (token) {
      try {
        await window.supabaseClient.rpc("logout_guru", { p_token: token });
      } catch (e) { }
    }
    this.clearSession();
    window.location.href = loginPath;
  }
};

window.SemanesGuru = {
  _cache: null,

  async getGuruList(forceRefresh = false) {
    if (this._cache && !forceRefresh) return this._cache;
    const { data, error } = await window.supabaseClient
      .from("v_data_guru")
      .select("*")
      .order("nama_guru", { ascending: true });
    if (error) throw error;
    this._cache = data || [];
    return this._cache;
  },

  async getGuruNames(forceRefresh = false) {
    const list = await this.getGuruList(forceRefresh);
    return list.map(g => g.nama_guru).filter(Boolean);
  },

  async getGuruTasmikNames(forceRefresh = false) {
    const list = await this.getGuruList(forceRefresh);
    return list
      .filter(g => (g.jawatan || "").toLowerCase().includes("guru pendidikan islam"))
      .map(g => g.nama_guru)
      .filter(Boolean);
  },

  async getGuruUnitMapping(forceRefresh = false) {
    const list = await this.getGuruList(forceRefresh);
    const mapping = {};
    list.forEach(g => {
      [g.uniform, g.persatuan, g.sukan, g.rumah_sukan].forEach(u => {
        const unit = (u || "").trim();
        if (unit) {
          if (!mapping[unit]) mapping[unit] = [];
          if (!mapping[unit].includes(g.nama_guru)) mapping[unit].push(g.nama_guru);
        }
      });
    });
    return mapping;
  }
};

window.SemanesDrive = {
  formatThumbnail(url, size = "w1000") {
    if (!url) return "";
    if (url.includes("drive.google.com") || url.includes("docs.google.com")) {
      const match = url.match(/[-\w]{25,}/);
      if (match) return `https://drive.google.com/thumbnail?id=${match[0]}&sz=${size}`;
    }
    return url;
  },

  fileToBase64(file) {
    return new Promise((resolve, reject) => {
      if (!file) { resolve(null); return; }
      const reader = new FileReader();
      reader.onload = () => {
        const raw = reader.result;
        resolve({ name: file.name, type: file.type, base64: raw.split(",")[1], dataUrl: raw });
      };
      reader.onerror = err => reject(err);
      reader.readAsDataURL(file);
    });
  },

  async uploadToDriveIfConfigured(file, folderTag = "umum") {
    if (!file) return "";
    const fileData = await this.fileToBase64(file);
    if (window.SEMANES_DRIVE_UPLOAD_URL) {
      const res = await fetch(window.SEMANES_DRIVE_UPLOAD_URL, {
        method: "POST",
        headers: { "Content-Type": "text/plain;charset=utf-8" },
        body: JSON.stringify({ action: "upload_drive", folder: folderTag, file: fileData })
      });
      const json = await res.json();
      if (json && json.success && json.url) return json.url;
      throw new Error((json && json.message) || "Gagal memuat naik ke Google Drive.");
    }
    if (file.type && file.type.startsWith("image/") && file.size <= 450 * 1024) {
      return fileData.dataUrl;
    }
    throw new Error("Sila masukkan pautan Google Drive, atau tetapkan SEMANES_DRIVE_UPLOAD_URL untuk muat naik fail terus ke Drive.");
  },

  async uploadDataUrlToDrive(dataUrl, fileName = "foto.jpg", folderTag = "foto_murid") {
    if (!dataUrl || !dataUrl.startsWith("data:")) return dataUrl;
    if (!window.SEMANES_DRIVE_UPLOAD_URL) return dataUrl;
    const match = dataUrl.match(/^data:([^;]+);base64,(.+)$/);
    if (!match) return dataUrl;
    const res = await fetch(window.SEMANES_DRIVE_UPLOAD_URL, {
      method: "POST",
      headers: { "Content-Type": "text/plain;charset=utf-8" },
      body: JSON.stringify({
        action: "upload_drive",
        folder: folderTag,
        file: { name: fileName, type: match[1], base64: match[2] }
      })
    });
    const json = await res.json();
    if (json && json.success && json.url) return json.url;
    throw new Error((json && json.message) || "Gagal memuat naik gambar ke Google Drive.");
  }
};
