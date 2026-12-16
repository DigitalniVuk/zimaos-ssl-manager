'use strict';

(() => {
  const COLOR_SCHEME_KEY = 'ssl-manager-color-scheme';
  const POLL_IDLE_MS = 15000;
  const POLL_BUSY_MS = 5000;

  const PROVIDER_LABELS = {
    duckdns: 'DuckDNS (DNS-01)',
    cloudflare: 'Cloudflare (DNS-01)',
    http01: 'HTTP-01',
  };

  const state = {
    status: null,
    config: null,
    routes: [],
    discoveredApps: [],
    logs: [],
    activeTab: 'overview',
    dirtySettings: false,
    busyLocal: false,
    busyStartMs: null,
    pollTimer: null,
    busyTickTimer: null,
    pendingToasts: [],
    confirmResolver: null,
    editingRouteId: null,
    editingRouteHasPassword: false,
  };

  const $ = (id) => document.getElementById(id);

  /* ========================================================================
     Utilities
     ======================================================================== */

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatDate(isoStr, { includeTime = false } = {}) {
    if (!isoStr) return '—';
    const dt = new Date(isoStr);
    if (Number.isNaN(dt.getTime())) return String(isoStr);
    if (includeTime) {
      return dt.toLocaleString(undefined, {
        year: 'numeric',
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
    }
    return dt.toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
    });
  }

  function formatHostCertPath(rawPath) {
    if (!rawPath) return '—';
    const str = String(rawPath);
    if (str.startsWith('/certs/')) {
      return '/DATA/AppData/ssl-manager/certs/' + str.slice('/certs/'.length);
    }
    if (str.startsWith('/host/zimaos-ssl/')) {
      return '/var/lib/casaos/ssl/' + str.slice('/host/zimaos-ssl/'.length);
    }
    return str;
  }

  function computeFqdn(subdomain, baseDomain) {
    const cleanBase = String(baseDomain || '').trim().toLowerCase();
    const cleanSub = String(subdomain || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
    if (!cleanSub || cleanSub === '@') return cleanBase || 'example.org';
    return cleanBase ? `${cleanSub}.${cleanBase}` : cleanSub;
  }

  function computeHttpsUrl(fqdn, httpsPort) {
    const port = Number(httpsPort) || 443;
    return port === 443 ? `https://${fqdn}` : `https://${fqdn}:${port}`;
  }

  function getEffectiveHttpsPort() {
    const cfgPort = (state.status && state.status.caddy && state.status.caddy.https_port) || 443;
    if (window.location.protocol === 'https:' && window.location.port) {
      const parsed = Number.parseInt(window.location.port, 10);
      if (Number.isFinite(parsed) && parsed > 0 && parsed <= 65535) {
        return parsed;
      }
    }
    return cfgPort;
  }

  async function copyToClipboard(text) {
    if (!text || text === '—') return false;
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {
        // Fallback below for LAN HTTP contexts
      }
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;inset:-9999px;opacity:0;';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (_) {
      ok = false;
    }
    ta.remove();
    return ok;
  }

  async function apiFetch(url, options = {}) {
    const opts = {
      headers: { Accept: 'application/json', ...(options.headers || {}) },
      ...options,
    };
    if (opts.body !== undefined && typeof opts.body !== 'string') {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(url, opts);
    let data = null;
    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      try {
        data = await res.json();
      } catch (_) {
        data = null;
      }
    } else {
      const text = await res.text().catch(() => '');
      data = text ? { detail: text } : null;
    }
    if (!res.ok) {
      const msg =
        (data && (data.detail || data.error || data.message)) ||
        `Request failed (${res.status})`;
      const err = new Error(typeof msg === 'string' ? msg : JSON.stringify(msg));
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  /* ========================================================================
     Theme Toggle (Two-State modern-web-guidance pattern)
     ======================================================================== */

  const colorSchemeMedia = window.matchMedia('(prefers-color-scheme: dark)');

  function getMetaScheme() {
    const meta = document.querySelector('meta[name="color-scheme"]');
    return meta ? meta.content : 'light dark';
  }

  function setMetaScheme(value) {
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.content = value;
  }

  function getSystemScheme() {
    return colorSchemeMedia.matches ? 'dark' : 'light';
  }

  function getRenderedScheme() {
    const content = getMetaScheme();
    if (content === 'dark' || content === 'light') return content;
    return getSystemScheme();
  }

  function toggleTheme() {
    const rendered = getRenderedScheme();
    const target = rendered === 'dark' ? 'light' : 'dark';
    const system = getSystemScheme();

    try {
      if (target === system) {
        localStorage.removeItem(COLOR_SCHEME_KEY);
      } else {
        localStorage.setItem(COLOR_SCHEME_KEY, target);
      }
    } catch (_) {
      // Storage blocked: still apply to current page
    }

    setMetaScheme(target === system ? 'light dark' : target);
  }

  function syncThemeFromStorage(event) {
    if (event.key !== null && event.key !== COLOR_SCHEME_KEY) return;
    const value = event.newValue;
    setMetaScheme(value === 'light' || value === 'dark' ? value : 'light dark');
  }

  /* ========================================================================
     Top-Layer Dialog & Popover Helpers
     ======================================================================== */

  let supportsDisplayTransition;
  function canTransitionDisplay() {
    if (supportsDisplayTransition !== undefined) return supportsDisplayTransition;
    if (!window.CSS?.supports?.('transition-behavior', 'allow-discrete') || !document.body) {
      return false;
    }
    const probe = document.createElement('div');
    probe.style.cssText = 'transition: display 1s allow-discrete !important; display: block;';
    document.body.appendChild(probe);
    getComputedStyle(probe).display;
    probe.style.display = 'none';
    supportsDisplayTransition = getComputedStyle(probe).display === 'block';
    probe.remove();
    return supportsDisplayTransition;
  }

  function supportsTopLayerExit() {
    return Boolean(window.CSS?.supports?.('overlay', 'auto') && canTransitionDisplay());
  }

  async function closeDialogAnimated(dialog, returnValue) {
    if (!dialog || !dialog.open) return;
    if (!supportsTopLayerExit()) {
      dialog.setAttribute('data-closing', '');
      const animations = dialog.getAnimations ? dialog.getAnimations({ subtree: true }) : [];
      if (animations.length > 0) {
        await Promise.race([
          Promise.allSettled(animations.map((a) => a.finished)),
          new Promise((r) => setTimeout(r, 400)),
        ]);
      }
      if (!dialog.hasAttribute('data-closing')) return;
      dialog.removeAttribute('data-closing');
    }
    if (returnValue !== undefined) {
      dialog.close(returnValue);
    } else {
      dialog.close();
    }
  }

  function installClosedByFallback() {
    if ('closedBy' in HTMLDialogElement.prototype) return;
    const isOutside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      dialog.addEventListener('pointerdown', (e) => {
        pressedOutside = isOutside(e, dialog);
      });
      dialog.addEventListener('pointerup', (e) => {
        if (pressedOutside && isOutside(e, dialog)) {
          closeDialogAnimated(dialog, '');
        }
      });
    }
  }

  function isAnyModalOpen() {
    return Boolean(document.querySelector('dialog[open]'));
  }

  /* ========================================================================
     Accessible Popover Toasts & ARIA Announcements
     ======================================================================== */

  const supportsPopover = Object.hasOwn(HTMLElement.prototype, 'popover');

  function announceSR(message) {
    if (typeof document.ariaNotify === 'function') {
      try {
        document.ariaNotify(message);
        return;
      } catch (_) {}
    }
    const live = $('sr-announcements');
    if (live) {
      live.textContent = '';
      requestAnimationFrame(() => {
        live.textContent = message;
      });
    }
  }

  function openToastRegion() {
    const region = $('toast-region');
    if (!region) return;
    if (supportsPopover) {
      try {
        if (!region.matches(':popover-open')) {
          region.showPopover();
        }
      } catch (_) {
        region.classList.add('is-open');
      }
    } else {
      region.classList.add('is-open');
    }
  }

  function closeToastRegionIfEmpty() {
    const region = $('toast-region');
    if (!region || region.children.length > 0) return;
    if (supportsPopover) {
      try {
        if (region.matches(':popover-open')) {
          region.hidePopover();
        }
      } catch (_) {}
    }
    region.classList.remove('is-open');
  }

  function flushPendingToasts() {
    if (isAnyModalOpen() || state.pendingToasts.length === 0) return;
    const queued = state.pendingToasts.splice(0);
    for (const item of queued) {
      showToast(item.message, item.type, item.durationMs);
    }
  }

  function showToast(message, type = 'success', durationMs = 5200) {
    if (!message) return;
    if (isAnyModalOpen()) {
      state.pendingToasts.push({ message, type, durationMs });
      return;
    }

    const region = $('toast-region');
    if (!region) return;

    const toast = document.createElement('div');
    toast.className = 'toast';
    toast.dataset.type = type;

    const textEl = document.createElement('div');
    textEl.className = 'toast-text';
    textEl.textContent = message;

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'toast-close';
    closeBtn.setAttribute('aria-label', 'Dismiss notification');
    closeBtn.textContent = '×';

    toast.append(textEl, closeBtn);
    region.appendChild(toast);
    openToastRegion();
    announceSR(message);

    let timerId = null;
    let paused = false;

    const dismiss = (manual = false) => {
      if (timerId) {
        clearTimeout(timerId);
        timerId = null;
      }
      const nextFocus = manual ? toast.nextElementSibling || toast.previousElementSibling : null;
      toast.remove();
      closeToastRegionIfEmpty();
      if (manual && nextFocus) {
        const nextBtn = nextFocus.querySelector('.toast-close');
        if (nextBtn) nextBtn.focus();
      }
    };

    const scheduleDismiss = () => {
      if (durationMs <= 0 || paused) return;
      timerId = setTimeout(() => {
        if (toast.contains(document.activeElement)) {
          paused = true;
          return;
        }
        dismiss(false);
      }, durationMs);
    };

    closeBtn.addEventListener('click', () => dismiss(true));
    toast.addEventListener('mouseenter', () => {
      paused = true;
      if (timerId) clearTimeout(timerId);
    });
    toast.addEventListener('mouseleave', () => {
      paused = false;
      scheduleDismiss();
    });
    toast.addEventListener('focusin', () => {
      paused = true;
      if (timerId) clearTimeout(timerId);
    });
    toast.addEventListener('focusout', () => {
      paused = false;
      scheduleDismiss();
    });

    scheduleDismiss();
  }

  /* ========================================================================
     Confirmation Modal
     ======================================================================== */

  function confirmAction({
    title = 'Confirm Action',
    message = 'Are you sure you want to continue?',
    confirmLabel = 'Confirm',
    danger = true,
  }) {
    const dialog = $('confirm-dialog');
    $('confirm-dialog-title').textContent = title;
    $('confirm-dialog-message').textContent = message;
    const okBtn = $('confirm-dialog-ok');
    okBtn.textContent = confirmLabel;
    okBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';

    return new Promise((resolve) => {
      state.confirmResolver = resolve;
      dialog.returnValue = '';
      dialog.showModal();
    });
  }

  /* ========================================================================
     Accessible Tabs
     ======================================================================== */

  function getTabs() {
    return Array.from(document.querySelectorAll('.tablist [role="tab"]'));
  }

  function selectTab(tabKey, { moveFocus = false, updateHash = true } = {}) {
    const tabs = getTabs();
    const targetTab = tabs.find((t) => t.dataset.tab === tabKey) || tabs[0];
    if (!targetTab) return;

    state.activeTab = targetTab.dataset.tab;

    for (const tab of tabs) {
      const active = tab === targetTab;
      tab.setAttribute('aria-selected', String(active));
      tab.tabIndex = active ? 0 : -1;
      tab.toggleAttribute('focusgroupstart', active);

      const panel = $(`panel-${tab.dataset.tab}`);
      if (panel) {
        if (active) {
          panel.removeAttribute('hidden');
        } else {
          panel.setAttribute('hidden', 'until-found');
        }
      }
    }

    targetTab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    if (moveFocus) targetTab.focus();
    if (updateHash) {
      try {
        history.replaceState(null, '', `#${state.activeTab}`);
      } catch (_) {}
    }
  }

  function initTabs() {
    const tabs = getTabs();
    const tablist = document.querySelector('.tablist');

    if (tablist) {
      tablist.addEventListener('click', (e) => {
        const btn = e.target.closest('[role="tab"]');
        if (btn && btn.dataset.tab) {
          selectTab(btn.dataset.tab, { moveFocus: true });
        }
      });

      tablist.addEventListener('keydown', (e) => {
        const current = e.target.closest('[role="tab"]');
        if (!current) return;
        const idx = tabs.indexOf(current);
        if (idx === -1) return;

        let nextIdx = null;
        if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
        else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = tabs.length - 1;

        if (nextIdx !== null) {
          e.preventDefault();
          selectTab(tabs[nextIdx].dataset.tab, { moveFocus: true });
        }
      });
    }

    // Auto-switch tab when browser Find-in-Page matches hidden="until-found" panel
    for (const panel of document.querySelectorAll('[role="tabpanel"]')) {
      panel.addEventListener('beforematch', () => {
        const key = panel.id.replace(/^panel-/, '');
        selectTab(key, { moveFocus: false });
      });
    }

    const hashTab = (window.location.hash || '').replace(/^#/, '');
    if (['overview', 'routes', 'settings', 'logs'].includes(hashTab)) {
      selectTab(hashTab, { moveFocus: false, updateHash: false });
    }
  }

  /* ========================================================================
     Busy State & Elapsed Timer
     ======================================================================== */

  function isBusy() {
    return Boolean(state.busyLocal || (state.status && state.status.busy));
  }

  function updateBusyUI(customTitle, customDesc) {
    const busy = isBusy();
    const banner = $('busy-banner');

    if (busy) {
      if (!state.busyStartMs) {
        state.busyStartMs = Date.now();
      }
      if (customTitle) $('busy-banner-title').textContent = customTitle;
      if (customDesc) $('busy-banner-desc').textContent = customDesc;
      banner.hidden = false;

      if (!state.busyTickTimer) {
        state.busyTickTimer = setInterval(() => {
          const secs = Math.max(0, Math.floor((Date.now() - state.busyStartMs) / 1000));
          $('busy-timer').textContent = `${secs}s`;
        }, 1000);
      }
      const secs = Math.max(0, Math.floor((Date.now() - state.busyStartMs) / 1000));
      $('busy-timer').textContent = `${secs}s`;
    } else {
      banner.hidden = true;
      state.busyStartMs = null;
      if (state.busyTickTimer) {
        clearInterval(state.busyTickTimer);
        state.busyTickTimer = null;
      }
    }

    const disableCertBtns = busy;
    for (const id of ['btn-issue-cert', 'btn-renew-cert', 'btn-sync-cert', 'btn-kpi-sync']) {
      const btn = $(id);
      if (btn) btn.disabled = disableCertBtns;
    }
  }

  /* ========================================================================
     Rendering
     ======================================================================== */

  function renderTopbar(status) {
    if (!status) return;
    const shaSuffix = status.git_sha && status.git_sha !== 'dev' ? ` (${status.git_sha.slice(0, 7)})` : '';
    $('header-version').textContent = `v${status.version || '1.0.0'}`;
    $('header-version').title = `Version ${status.version || '1.0.0'}${shaSuffix}`;

    const domainText = status.domain
      ? status.include_wildcard
        ? `${status.domain} • *.${status.domain}`
        : status.domain
      : 'Domain not configured';
    $('header-domain').textContent = domainText;

    const pill = $('header-https-pill');
    const pillText = $('header-https-text');
    const caddy = status.caddy || {};
    const cert = status.active_cert;

    if (!caddy.proxy_enabled) {
      pill.dataset.state = 'neutral';
      pillText.textContent = 'Proxy Disabled';
    } else if (caddy.last_error) {
      pill.dataset.state = 'danger';
      pillText.textContent = 'Proxy Error';
    } else if (caddy.https_active && cert && !cert.is_expired && !cert.is_staging) {
      pill.dataset.state = 'ok';
      pillText.textContent = `HTTPS Active :${caddy.https_port || 443}`;
    } else if (caddy.https_active && cert && cert.is_staging) {
      pill.dataset.state = 'warning';
      pillText.textContent = `Staging HTTPS :${caddy.https_port || 443}`;
    } else if (caddy.running) {
      pill.dataset.state = 'warning';
      pillText.textContent = 'HTTP Only (No Cert)';
    } else {
      pill.dataset.state = 'danger';
      pillText.textContent = 'Caddy Stopped';
    }

    $('last-updated').textContent = `Updated ${new Date().toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })}`;
  }

  function renderBanners(status) {
    updateBusyUI();
    $('setup-banner').hidden = Boolean(!status || status.acme_configured);
  }

  function renderKpis(status, config) {
    if (!status) return;

    // 1. Active Certificate KPI
    const cert = status.active_cert;
    const certBadge = $('kpi-cert-badge');
    const certVal = $('kpi-cert-value');
    const certSub = $('kpi-cert-sub');
    const certBar = $('kpi-cert-bar');

    if (!cert) {
      certBadge.className = 'badge badge-neutral';
      certBadge.textContent = 'Missing';
      certVal.textContent = 'No Cert';
      certSub.textContent = status.acme_configured
        ? 'Ready to issue Let\'s Encrypt cert'
        : 'Configure ACME credentials first';
      certBar.style.width = '0%';
      certBar.dataset.state = 'neutral';
    } else {
      const days = Number(cert.days_remaining);
      const pct = Math.max(0, Math.min(100, Math.round((days / 90) * 100)));
      certBar.style.width = `${pct}%`;

      if (cert.is_expired || days <= 0) {
        certBadge.className = 'badge badge-danger';
        certBadge.textContent = 'Expired';
        certVal.textContent = 'Expired';
        certBar.dataset.state = 'danger';
      } else if (cert.is_staging) {
        certBadge.className = 'badge badge-warning';
        certBadge.textContent = 'Staging';
        certVal.textContent = `${days}d left`;
        certBar.dataset.state = 'warning';
      } else if (days <= 14) {
        certBadge.className = 'badge badge-danger';
        certBadge.textContent = 'Expiring Soon';
        certVal.textContent = `${days}d left`;
        certBar.dataset.state = 'danger';
      } else if (days <= 30) {
        certBadge.className = 'badge badge-warning';
        certBadge.textContent = 'Renew Due';
        certVal.textContent = `${days}d left`;
        certBar.dataset.state = 'warning';
      } else {
        certBadge.className = 'badge badge-ok';
        certBadge.textContent = "Valid Let's Encrypt";
        certVal.textContent = `${days}d left`;
        certBar.dataset.state = 'ok';
      }

      const sanCount = Array.isArray(cert.sans) ? cert.sans.length : 0;
      const hasWildcard = Array.isArray(cert.sans) && cert.sans.some((s) => s.startsWith('*.'));
      certSub.textContent = `${sanCount} SAN${sanCount === 1 ? '' : 's'}${hasWildcard ? ' • Wildcard' : ''} • Until ${formatDate(cert.not_after)}`;
    }

    // 2. ZimaOS System SSL KPI
    const zCert = status.zimaos_cert;
    const zBadge = $('kpi-zimaos-badge');
    const zVal = $('kpi-zimaos-value');
    const zSub = $('kpi-zimaos-sub');

    if (!zCert) {
      zBadge.className = 'badge badge-neutral';
      zBadge.textContent = 'Not Found';
      zVal.textContent = 'Unavailable';
      zSub.textContent = '/var/lib/casaos/ssl not mounted or empty';
    } else if (zCert.is_self_signed) {
      zBadge.className = 'badge badge-warning';
      zBadge.textContent = 'Self-Signed';
      zVal.textContent = 'Self-Signed';
      zSub.textContent = 'Replace with Let\'s Encrypt via Sync Now';
    } else if (zCert.is_expired) {
      zBadge.className = 'badge badge-danger';
      zBadge.textContent = 'Expired';
      zVal.textContent = 'Expired';
      zSub.textContent = `Issuer: ${zCert.issuer}`;
    } else if (zCert.is_staging) {
      zBadge.className = 'badge badge-warning';
      zBadge.textContent = 'Staging Synced';
      zVal.textContent = 'Staging';
      zSub.textContent = `${zCert.days_remaining}d left • ${zCert.issuer}`;
    } else {
      zBadge.className = 'badge badge-ok';
      zBadge.textContent = "Synced Let's Encrypt";
      zVal.textContent = 'Trusted';
      zSub.textContent = `${zCert.days_remaining}d left • ${zCert.issuer}`;
    }

    // 3. HTTPS Reverse Proxy KPI
    const caddy = status.caddy || {};
    const pBadge = $('kpi-proxy-badge');
    const pVal = $('kpi-proxy-value');
    const pSub = $('kpi-proxy-sub');
    const routeCount = Number(caddy.route_count || 0);

    if (!caddy.proxy_enabled) {
      pBadge.className = 'badge badge-neutral';
      pBadge.textContent = 'Disabled';
      pVal.textContent = 'Off';
      pSub.textContent = 'Enable in ACME & Proxy Settings';
    } else if (caddy.last_error) {
      pBadge.className = 'badge badge-danger';
      pBadge.textContent = 'Error';
      pVal.textContent = `${routeCount} route${routeCount === 1 ? '' : 's'}`;
      pSub.textContent = caddy.last_error;
    } else if (caddy.https_active) {
      pBadge.className = 'badge badge-ok';
      pBadge.textContent = `HTTPS :${caddy.https_port || 443}`;
      pVal.textContent = `${routeCount} route${routeCount === 1 ? '' : 's'}`;
      pSub.textContent = `Caddy v2 • :${caddy.http_port || 80} → :${caddy.https_port || 443}`;
    } else if (caddy.running) {
      pBadge.className = 'badge badge-warning';
      pBadge.textContent = `HTTP :${caddy.http_port || 80}`;
      pVal.textContent = `${routeCount} route${routeCount === 1 ? '' : 's'}`;
      pSub.textContent = 'Waiting for TLS cert to activate HTTPS';
    } else {
      pBadge.className = 'badge badge-danger';
      pBadge.textContent = 'Stopped';
      pVal.textContent = `${routeCount} route${routeCount === 1 ? '' : 's'}`;
      pSub.textContent = 'Caddy process is not running';
    }

    // 4. Auto-Renewal KPI
    const acme = config && config.acme ? config.acme : {};
    const autoRenew = acme.auto_renew !== undefined ? Boolean(acme.auto_renew) : true;
    const renewDays = acme.renew_before_days || 30;
    const providerKey = status.provider || acme.provider || 'duckdns';

    const rBadge = $('kpi-renew-badge');
    rBadge.className = autoRenew ? 'badge badge-ok' : 'badge badge-neutral';
    rBadge.textContent = autoRenew ? 'Enabled' : 'Disabled';
    $('kpi-renew-value').textContent = autoRenew ? `≤ ${renewDays}d` : 'Manual';
    $('kpi-renew-sub').textContent = PROVIDER_LABELS[providerKey] || providerKey;
    $('kpi-renew-next').textContent =
      autoRenew && status.next_renewal_check
        ? `Next check: ${formatDate(status.next_renewal_check, { includeTime: true })}`
        : autoRenew
          ? 'Checks every 6 hours'
          : 'Auto-renewal paused';
  }

  function renderOverview(status) {
    if (!status) return;

    // Staging vs Production mode pill on Action Bar
    const envBadge = $('acme-env-badge');
    const envHint = $('acme-env-hint');
    if (status.staging) {
      envBadge.className = 'badge badge-warning';
      envBadge.textContent = 'Staging Mode (Test)';
      envHint.textContent =
        'Staging certificates avoid Let\'s Encrypt rate limits but show browser warnings. Switch off Staging in Settings for Production.';
    } else {
      envBadge.className = 'badge badge-ok';
      envBadge.textContent = 'Production (Browser-Trusted)';
      envHint.textContent =
        'Issues a browser-trusted Let\'s Encrypt certificate, syncs ZimaOS SSL, and reloads Caddy HTTPS.';
    }

    // Active Certificate Details
    const cert = status.active_cert;
    const emptyEl = $('cert-empty-state');
    const dlEl = $('cert-details-dl');
    const detailBadge = $('cert-detail-status');

    if (!cert) {
      emptyEl.hidden = false;
      dlEl.hidden = true;
      detailBadge.className = 'badge badge-neutral';
      detailBadge.textContent = 'Not Issued';
    } else {
      emptyEl.hidden = true;
      dlEl.hidden = false;

      if (cert.is_expired) {
        detailBadge.className = 'badge badge-danger';
        detailBadge.textContent = 'Expired';
      } else if (cert.is_staging) {
        detailBadge.className = 'badge badge-warning';
        detailBadge.textContent = 'Staging Cert';
      } else if (cert.is_self_signed) {
        detailBadge.className = 'badge badge-warning';
        detailBadge.textContent = 'Self-Signed';
      } else {
        detailBadge.className = 'badge badge-ok';
        detailBadge.textContent = 'Valid Production';
      }

      $('cert-subject').textContent = cert.subject || '—';
      $('cert-issuer').textContent = cert.issuer || '—';
      $('cert-not-before').textContent = formatDate(cert.not_before, { includeTime: true });
      $('cert-not-after').textContent = formatDate(cert.not_after, { includeTime: true });
      $('cert-fingerprint').textContent = cert.fingerprint_sha256 || '—';

      const days = Number(cert.days_remaining);
      const daysCls = cert.is_expired || days <= 14 ? 'badge-danger' : days <= 30 ? 'badge-warning' : 'badge-ok';
      $('cert-days-left').innerHTML = `<span class="badge ${daysCls} mono">${
        cert.is_expired ? 'Expired' : `${days} day${days === 1 ? '' : 's'}`
      }</span>`;

      const clsLabel = cert.is_staging
        ? '<span class="badge badge-warning">Let\'s Encrypt Staging</span>'
        : cert.is_self_signed
          ? '<span class="badge badge-warning">Self-Signed</span>'
          : '<span class="badge badge-ok">Let\'s Encrypt Production</span>';
      $('cert-class').innerHTML = clsLabel;

      const sansWrap = $('cert-sans');
      const sans = Array.isArray(cert.sans) ? cert.sans : [];
      sansWrap.innerHTML = sans.length
        ? sans.map((san) => `<span class="san-chip">${escapeHtml(san)}</span>`).join('')
        : '<span class="muted">None</span>';
    }

    // ZimaOS Host Certificate Box
    const zCert = status.zimaos_cert;
    const zStatusBadge = $('zimaos-cert-status');
    const zContent = $('zimaos-cert-content');

    if (!zCert) {
      zStatusBadge.className = 'badge badge-neutral';
      zStatusBadge.textContent = 'Not Found';
      zContent.innerHTML =
        '<p class="muted">No certificate detected in <code class="mono">/var/lib/casaos/ssl</code>. Issue a certificate and click <strong>Sync to ZimaOS</strong>.</p>';
    } else {
      if (zCert.is_self_signed) {
        zStatusBadge.className = 'badge badge-warning';
        zStatusBadge.textContent = 'Self-Signed';
      } else if (zCert.is_expired) {
        zStatusBadge.className = 'badge badge-danger';
        zStatusBadge.textContent = 'Expired';
      } else if (zCert.is_staging) {
        zStatusBadge.className = 'badge badge-warning';
        zStatusBadge.textContent = 'Staging';
      } else {
        zStatusBadge.className = 'badge badge-ok';
        zStatusBadge.textContent = 'Synced LE';
      }

      const warningHtml = zCert.is_self_signed
        ? '<p class="hint-note">ZimaOS is still using its factory self-signed cert. Click <strong>Sync to ZimaOS</strong> after issuing your Let\'s Encrypt cert (your original self-signed cert is backed up automatically).</p>'
        : '';

      zContent.innerHTML = `
        <div class="mini-kv"><span>Subject</span><span class="mono">${escapeHtml(zCert.subject)}</span></div>
        <div class="mini-kv"><span>Issuer</span><span>${escapeHtml(zCert.issuer)}</span></div>
        <div class="mini-kv"><span>Expires</span><span class="mono">${escapeHtml(formatDate(zCert.not_after))} (${escapeHtml(zCert.days_remaining)}d)</span></div>
        ${warningHtml}
      `;
    }

    // System-Wide Cert Paths Box (host-ready paths for Docker mounts)
    const paths = status.cert_paths || {};
    $('path-live-fullchain').textContent = formatHostCertPath(paths.live_fullchain);
    $('path-live-privkey').textContent = formatHostCertPath(paths.live_privkey);
    $('path-zimaos-fullchain').textContent = formatHostCertPath(paths.zimaos_fullchain);
    $('path-zimaos-privkey').textContent = formatHostCertPath(paths.zimaos_privkey);
  }

  function renderDiscoveredApps() {
    const grid = $('discovered-apps-grid');
    const apps = state.discoveredApps || [];
    const domain = (state.status && state.status.domain) || (state.config && state.config.acme && state.config.acme.domain) || 'peric-net.duckdns.org';
    const httpsPort = getEffectiveHttpsPort();

    if (apps.length === 0) {
      grid.innerHTML = '<div class="empty-inline muted">No ZimaOS apps discovered yet. You can still add any custom route below.</div>';
      return;
    }

    grid.innerHTML = apps
      .map((app) => {
        const fqdn = computeFqdn(app.suggested_subdomain, domain);
        const previewUrl = computeHttpsUrl(fqdn, httpsPort);
        const statusLower = String(app.status || 'unknown').toLowerCase();
        const statusClass =
          statusLower === 'running' || statusLower === 'host'
            ? 'badge-ok'
            : statusLower === 'installed'
              ? 'badge-info'
              : 'badge-neutral';

        const actionsHtml = app.already_routed
          ? `
              <span class="badge badge-ok">${app.zimaos_url_synced ? 'HTTPS + Dashboard Synced' : 'HTTPS Active'}</span>
              <button type="button" class="btn btn-sm btn-secondary" data-action="edit-route" data-route-id="${escapeHtml(app.route_id)}">Edit Route</button>
            `
          : `
              <button type="button" class="btn btn-sm btn-primary" data-action="quick-enable-app" data-app-id="${escapeHtml(app.app_id)}">1-Click Enable HTTPS</button>
              <button type="button" class="btn btn-sm btn-secondary" data-action="customize-app" data-app-id="${escapeHtml(app.app_id)}">Customize</button>
            `;

        return `
          <article class="card app-card">
            <header class="app-card-head">
              <h3 class="app-card-title">${escapeHtml(app.name)}</h3>
              <span class="badge ${statusClass}">${escapeHtml(app.status || 'detected')}</span>
            </header>
            <div class="app-card-meta">
              <span class="app-card-route-preview">${escapeHtml(previewUrl)}</span>
              <span class="mono muted">Upstream: ${escapeHtml(app.scheme || 'http')}://${escapeHtml(app.target)}</span>
            </div>
            <footer class="app-card-actions">${actionsHtml}</footer>
          </article>
        `;
      })
      .join('');
  }

  function renderRoutesTable() {
    const tbody = $('routes-tbody');
    const routes = state.routes || [];
    $('tab-routes-count').textContent = String(routes.length);

    if (routes.length === 0) {
      tbody.innerHTML =
        '<tr><td colspan="6" class="empty-cell muted">No HTTPS routes configured yet. Use 1-Click Enable above or click <strong>Add Custom Route</strong>.</td></tr>';
      return;
    }

    tbody.innerHTML = routes
      .map((route) => {
        const accessBadge = route.lan_only
          ? '<span class="badge badge-info" title="Restricted to LAN & private VPN IPs">LAN Only</span>'
          : '<span class="badge badge-ok" title="Accessible from any IP">Public</span>';

        const zimaosSsoBadge = route.require_zimaos_auth
          ? `<span class="badge badge-violet" title="${
              route.zimaos_admin_only !== false
                ? 'Locked behind ZimaOS Admin Login (SSO)'
                : 'Locked behind ZimaOS Login (SSO)'
            }">🛡️ ${route.zimaos_admin_only !== false ? 'ZimaOS Admin' : 'ZimaOS Login'}</span>`
          : '';

        const authBadge = route.basic_auth_enabled
          ? `<span class="badge badge-violet" title="HTTP Basic Auth (${escapeHtml(route.basic_auth_user || 'protected')})">🔒 Password</span>`
          : '';

        const wsBadge = route.websocket
          ? '<span class="badge badge-neutral" title="WebSockets enabled">WS</span>'
          : '';

        const zimaUrlBadge = route.zimaos_url_synced
          ? '<span class="badge badge-ok" title="ZimaOS Dashboard Web URL points to this HTTPS subdomain">Dashboard URL</span>'
          : '';

        const httpsPort = getEffectiveHttpsPort();
        const safeUrl = route.fqdn ? computeHttpsUrl(route.fqdn, httpsPort) : (route.url || '');

        return `
          <tr class="${route.enabled ? '' : 'row-disabled'}" data-route-id="${escapeHtml(route.id)}">
            <th scope="row" data-label="Service">
              <span class="route-service-name">${escapeHtml(route.name)}</span>
            </th>
            <td data-label="HTTPS URL">
              <a class="route-link" href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer">
                <span>${escapeHtml(safeUrl)}</span>
                <svg class="icon" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>
                  <polyline points="15 3 21 3 21 9"/>
                  <line x1="10" x2="21" y1="14" y2="3"/>
                </svg>
              </a>
            </td>
            <td data-label="Upstream" class="mono">${escapeHtml(route.target_scheme || 'http')}://${escapeHtml(route.target)}</td>
            <td data-label="Access & Security">
              <div class="route-badges">${accessBadge}${zimaosSsoBadge}${authBadge}${wsBadge}${zimaUrlBadge}</div>
            </td>
            <td data-label="Enabled">
              <input
                type="checkbox"
                switch
                role="switch"
                data-action="toggle-route"
                data-route-id="${escapeHtml(route.id)}"
                aria-label="Enable HTTPS route for ${escapeHtml(route.name)}"
                ${route.enabled ? 'checked' : ''}
              >
            </td>
            <td data-label="Actions" class="cell-actions">
              <div class="row-actions">
                <button type="button" class="btn btn-xs btn-secondary" data-action="edit-route" data-route-id="${escapeHtml(route.id)}">Edit</button>
                <button type="button" class="btn btn-xs btn-danger-ghost" data-action="delete-route" data-route-id="${escapeHtml(route.id)}">Delete</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join('');
  }

  function updateProviderHints() {
    const provider = $('cfg-provider').value;
    const tokenField = $('cfg-token-field');
    const tokenLabel = $('cfg-token-label');
    const tokenHint = $('cfg-token-hint');
    const wildcardInput = $('cfg-wildcard');

    if (provider === 'http01') {
      tokenField.hidden = true;
      wildcardInput.disabled = true;
      if (wildcardInput.checked) wildcardInput.checked = false;
    } else {
      tokenField.hidden = false;
      wildcardInput.disabled = false;
      if (provider === 'cloudflare') {
        tokenLabel.textContent = 'Cloudflare DNS API Token';
        tokenHint.textContent =
          'Scoped Cloudflare API Token with Zone:DNS:Edit permission. Leave blank to keep the existing token.';
      } else {
        tokenLabel.textContent = 'DuckDNS API Token';
        tokenHint.textContent =
          'Your DuckDNS account token from duckdns.org. Leave blank to keep the existing stored token.';
      }
    }
  }

  function updateWildcardPreview() {
    const dom = ($('cfg-domain').value || 'domain').trim() || 'domain';
    $('wildcard-preview').textContent = `*.${dom}`;
  }

  function setSettingsDirty(dirty) {
    state.dirtySettings = dirty;
    $('unsaved-badge').hidden = !dirty;
    $('btn-discard-settings').disabled = !dirty;
  }

  function renderSettingsForm(config, { force = false } = {}) {
    if (!config || (state.dirtySettings && !force)) return;
    const acme = config.acme || {};
    const proxy = config.proxy || {};
    const sync = config.sync || {};

    $('cfg-provider').value = acme.provider || 'duckdns';
    $('cfg-domain').value = acme.domain || '';
    $('cfg-email').value = acme.email || '';
    $('cfg-dns-token').value = '';
    $('cfg-dns-token').type = 'password';
    $('btn-toggle-token').setAttribute('aria-pressed', 'false');
    $('btn-toggle-token').setAttribute('aria-label', 'Show DNS token');

    const tokenStatus = $('cfg-token-status');
    const clearBtn = $('btn-clear-token');
    if (acme.has_token) {
      tokenStatus.className = 'badge badge-ok mono';
      tokenStatus.textContent = acme.dns_token ? `Stored (${acme.dns_token})` : 'Token stored';
      clearBtn.hidden = false;
    } else {
      tokenStatus.className = 'badge badge-warning mono';
      tokenStatus.textContent = 'Not set';
      clearBtn.hidden = true;
    }

    $('cfg-wildcard').checked = Boolean(acme.include_wildcard);
    $('cfg-staging').checked = Boolean(acme.staging);
    $('cfg-auto-renew').checked = Boolean(acme.auto_renew);
    $('cfg-renew-days').value = acme.renew_before_days ?? 30;
    $('cfg-propagation').value = acme.propagation_seconds ?? 60;

    $('cfg-proxy-enabled').checked = Boolean(proxy.enabled);
    $('cfg-hsts').checked = Boolean(proxy.hsts_enabled);
    $('cfg-http-port').value = proxy.http_port ?? 80;
    $('cfg-https-port').value = proxy.https_port ?? 443;

    $('cfg-sync-zimaos').checked = Boolean(sync.sync_zimaos_ssl);
    $('cfg-sync-app-urls').checked = sync.sync_app_urls !== undefined ? Boolean(sync.sync_app_urls) : true;
    $('cfg-zimaos-port').value = sync.zimaos_ssl_port ?? 8443;

    updateProviderHints();
    updateWildcardPreview();
    setSettingsDirty(false);
    $('settings-status-msg').textContent = '';
  }

  function renderLogs() {
    const tbody = $('logs-tbody');
    const logs = Array.isArray(state.logs) ? state.logs : [];
    $('tab-logs-count').textContent = String(logs.length);

    const levelFilter = $('log-level-filter').value || 'all';
    const query = ($('log-search-input').value || '').trim().toLowerCase();

    const filtered = logs.filter((entry) => {
      const lvl = String(entry.level || 'info').toLowerCase();
      if (levelFilter === 'info' && lvl !== 'info' && lvl !== 'success') return false;
      if (levelFilter === 'warning' && lvl !== 'warning') return false;
      if (levelFilter === 'error' && lvl !== 'error') return false;
      if (query) {
        const hay = `${entry.category || ''} ${entry.message || ''} ${entry.details || ''}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-cell muted">${
        logs.length === 0 ? 'No activity logs recorded yet.' : 'No log entries match the active filter.'
      }</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((entry) => {
        const lvl = String(entry.level || 'info').toLowerCase();
        const badgeCls =
          lvl === 'success'
            ? 'badge-ok'
            : lvl === 'warning'
              ? 'badge-warning'
              : lvl === 'error'
                ? 'badge-danger'
                : 'badge-info';

        const detailsHtml = entry.details
          ? `<details class="log-details"><summary>View command output</summary><pre>${escapeHtml(entry.details)}</pre></details>`
          : '';

        return `
          <tr>
            <th scope="row" data-label="Time" class="log-time mono">${escapeHtml(formatDate(entry.timestamp, { includeTime: true }))}</th>
            <td data-label="Level"><span class="badge ${badgeCls}">${escapeHtml(lvl)}</span></td>
            <td data-label="Operation"><span class="badge badge-neutral mono">${escapeHtml(entry.category || 'system')}</span></td>
            <td data-label="Details">
              <div class="log-message">${escapeHtml(entry.message || '')}</div>
              ${detailsHtml}
            </td>
          </tr>
        `;
      })
      .join('');
  }

  /* ========================================================================
     Data Fetching & Auto-Refresh
     ======================================================================== */

  async function refreshAll({ silent = false, forceConfig = false } = {}) {
    const refreshBtn = $('btn-refresh');
    if (!silent && refreshBtn) refreshBtn.classList.add('is-spinning');

    try {
      const [status, routes, discoveredApps, logs, config] = await Promise.all([
        apiFetch('/api/status'),
        apiFetch('/api/routes'),
        apiFetch('/api/apps/discover'),
        apiFetch('/api/logs'),
        forceConfig || !state.dirtySettings ? apiFetch('/api/config') : Promise.resolve(state.config),
      ]);

      state.status = status;
      state.routes = Array.isArray(routes) ? routes : [];
      state.discoveredApps = Array.isArray(discoveredApps) ? discoveredApps : [];
      state.logs = Array.isArray(logs) ? logs : [];
      if (config) state.config = config;

      $('api-error-banner').hidden = true;

      renderTopbar(state.status);
      renderBanners(state.status);
      renderKpis(state.status, state.config);
      renderOverview(state.status);
      renderDiscoveredApps();
      renderRoutesTable();
      renderSettingsForm(state.config, { force: forceConfig });
      renderLogs();
    } catch (err) {
      $('api-error-text').textContent = err.message || 'Connection error. Retrying automatically…';
      $('api-error-banner').hidden = false;
      if (!silent) {
        showToast(`Failed to refresh: ${err.message}`, 'error');
      }
    } finally {
      if (refreshBtn) refreshBtn.classList.remove('is-spinning');
      scheduleNextPoll();
    }
  }

  function isUserEditingInput() {
    const el = document.activeElement;
    if (!el) return false;
    const tag = el.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
      return Boolean(el.closest('#settings-form, #route-form'));
    }
    return false;
  }

  function scheduleNextPoll() {
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
    const interval = isBusy() ? POLL_BUSY_MS : POLL_IDLE_MS;
    state.pollTimer = setTimeout(async () => {
      if (document.hidden || isAnyModalOpen() || isUserEditingInput()) {
        scheduleNextPoll();
        return;
      }
      await refreshAll({ silent: true, forceConfig: false });
    }, interval);
  }

  /* ========================================================================
     Certificate & Proxy Actions
     ======================================================================== */

  async function handleIssueCert() {
    if (isBusy()) return;

    if (state.dirtySettings) {
      showToast('Please save or discard your unsaved Settings before issuing a certificate.', 'warning');
      selectTab('settings');
      return;
    }

    const staging = Boolean(state.status && state.status.staging);
    const hasExistingCert = Boolean(state.status && state.status.active_cert);
    const activeIsDifferentEnv =
      hasExistingCert && Boolean(state.status.active_cert.is_staging) !== staging;

    state.busyLocal = true;
    state.busyStartMs = Date.now();
    updateBusyUI(
      `Issuing Let's Encrypt (${staging ? 'Staging' : 'Production'}) certificate…`,
      'Running lego DNS-01 challenge, exporting PEMs, syncing ZimaOS SSL, and reloading Caddy (~30–60s).'
    );
    scheduleNextPoll();

    try {
      const res = await apiFetch('/api/certs/issue', {
        method: 'POST',
        body: { force: activeIsDifferentEnv, staging },
      });

      if (res && res.ok) {
        const extras = [];
        if (res.synced) extras.push('ZimaOS synced');
        if (res.caddy_reloaded) extras.push('Caddy reloaded');
        const suffix = extras.length ? ` (${extras.join(', ')})` : '';
        showToast(`Certificate issued successfully${suffix}.`, 'success', 6500);
      } else {
        showToast(`Certificate issuance failed: ${(res && res.error) || 'See Activity Logs for details.'}`, 'error', 8000);
      }
    } catch (err) {
      showToast(`Certificate issuance failed: ${err.message}`, 'error', 8000);
    } finally {
      state.busyLocal = false;
      await refreshAll({ silent: true });
    }
  }

  async function handleRenewCert() {
    if (isBusy()) return;

    const ok = await confirmAction({
      title: 'Force Certificate Renewal?',
      message:
        'This will immediately request a fresh certificate from Let\'s Encrypt even if the current certificate is not yet inside the renewal window.',
      confirmLabel: 'Force Renew',
      danger: false,
    });
    if (!ok) return;

    state.busyLocal = true;
    state.busyStartMs = Date.now();
    updateBusyUI(
      'Renewing Let\'s Encrypt certificate…',
      'Completing DNS-01 validation, syncing ZimaOS SSL, and reloading Caddy (~30–60s).'
    );
    scheduleNextPoll();

    try {
      const res = await apiFetch('/api/certs/renew', {
        method: 'POST',
        body: { force: true },
      });
      if (res && res.ok) {
        showToast(
          res.renewed
            ? 'Certificate renewed, synced, and reloaded.'
            : 'Certificate checked — no renewal was needed.',
          'success'
        );
      } else {
        showToast(`Renewal failed: ${(res && res.error) || 'Check Activity Logs.'}`, 'error', 8000);
      }
    } catch (err) {
      showToast(`Renewal failed: ${err.message}`, 'error', 8000);
    } finally {
      state.busyLocal = false;
      await refreshAll({ silent: true });
    }
  }

  async function handleSyncZimaos() {
    try {
      const res = await apiFetch('/api/certs/sync', { method: 'POST' });
      if (res && res.ok) {
        showToast(res.message || 'Certificate synced to ZimaOS SSL.', 'success');
      } else {
        showToast(`ZimaOS sync failed: ${(res && res.error) || 'Unknown error'}`, 'error', 7000);
      }
    } catch (err) {
      showToast(`ZimaOS sync failed: ${err.message}`, 'error', 7000);
    } finally {
      await refreshAll({ silent: true });
    }
  }

  async function handleReloadProxy() {
    const btn = $('btn-kpi-reload');
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch('/api/proxy/reload', { method: 'POST' });
      if (res && res.ok) {
        showToast('Caddy HTTPS reverse proxy reloaded.', 'success');
      } else {
        showToast(`Proxy reload warning: ${(res && res.error) || 'Check Activity Logs'}`, 'warning', 7000);
      }
    } catch (err) {
      showToast(`Proxy reload failed: ${err.message}`, 'error', 7000);
    } finally {
      if (btn) btn.disabled = false;
      await refreshAll({ silent: true });
    }
  }

  /* ========================================================================
     Routes CRUD & 1-Click App Enable
     ======================================================================== */

  function updateRoutePreview() {
    const domain =
      (state.status && state.status.domain) ||
      (state.config && state.config.acme && state.config.acme.domain) ||
      'peric-net.duckdns.org';
    const httpsPort = getEffectiveHttpsPort();
    const sub = $('route-subdomain').value;
    const scheme = $('route-scheme').value || 'http';
    const target = ($('route-target').value || '127.0.0.1:8080').trim();

    $('route-preview-url').textContent = computeHttpsUrl(computeFqdn(sub, domain), httpsPort);
    $('route-preview-target').textContent = `${scheme}://${target || '…'}`;
  }

  function updateRouteAuthVisibility() {
    const enabled = $('route-auth-enabled').checked;
    $('route-auth-fields').hidden = !enabled;
  }

  function updateRouteZimaosAuthVisibility() {
    const sub = ($('route-subdomain').value || '').trim();
    const appId = ($('route-app-id').value || '').trim();
    const isApexDashboard = !sub || appId === 'zimaos-dashboard';
    $('route-zimaos-auth-row').hidden = isApexDashboard;
    if (isApexDashboard) {
      $('route-zimaos-auth').checked = false;
    }
    const ssoEnabled = !isApexDashboard && $('route-zimaos-auth').checked;
    $('route-zimaos-admin-row').hidden = !ssoEnabled;
  }

  function setRouteDialogError(message) {
    const box = $('route-dialog-error');
    if (!message) {
      box.hidden = true;
      box.textContent = '';
    } else {
      box.hidden = false;
      box.textContent = message;
    }
  }

  function openRouteDialog(data = null, isEdit = false) {
    const dialog = $('route-dialog');
    state.editingRouteId = isEdit && data ? data.id : null;
    state.editingRouteHasPassword = Boolean(isEdit && data && data.has_password);

    $('route-dialog-title').textContent = isEdit ? `Edit Route: ${data.name}` : 'Add HTTPS Route';
    $('btn-save-route').textContent = isEdit ? 'Save Changes' : 'Create Route';
    setRouteDialogError('');

    $('route-id').value = isEdit && data ? data.id : '';
    $('route-app-id').value = data && data.app_id ? data.app_id : '';
    $('route-name').value = data && data.name ? data.name : '';
    $('route-subdomain').value =
      data && data.subdomain !== undefined
        ? data.subdomain
        : data && data.suggested_subdomain !== undefined
          ? data.suggested_subdomain
          : '';
    $('route-scheme').value = (data && (data.target_scheme || data.scheme)) || 'http';
    $('route-target').value = data && data.target ? data.target : '';
    $('route-enabled').checked = data && data.enabled !== undefined ? Boolean(data.enabled) : true;
    $('route-lan-only').checked = Boolean(data && data.lan_only);
    $('route-websocket').checked = data && data.websocket !== undefined ? Boolean(data.websocket) : true;
    const routeAppId = data && data.app_id ? data.app_id : '';
    const isDockerApp = Boolean(routeAppId && routeAppId !== 'zimaos-dashboard');
    $('route-sync-url-row').hidden = !isDockerApp;
    $('route-sync-zimaos-url').checked =
      data && data.sync_zimaos_url !== undefined ? Boolean(data.sync_zimaos_url) : true;
    $('btn-restore-route-url').hidden = !(isEdit && isDockerApp && data && data.zimaos_url_synced);
    $('route-zimaos-auth').checked = Boolean(data && data.require_zimaos_auth);
    $('route-zimaos-admin-only').checked =
      data && data.zimaos_admin_only !== undefined ? Boolean(data.zimaos_admin_only) : true;
    $('route-auth-enabled').checked = Boolean(data && data.basic_auth_enabled);
    $('route-auth-user').value = data && data.basic_auth_user ? data.basic_auth_user : '';
    $('route-auth-password').value = '';
    $('route-auth-password').type = 'password';
    $('btn-toggle-route-pw').setAttribute('aria-pressed', 'false');
    $('btn-toggle-route-pw').setAttribute('aria-label', 'Show route password');
    $('route-clear-password').checked = false;

    $('route-auth-status').hidden = !state.editingRouteHasPassword;
    $('route-clear-pw-wrap').hidden = !state.editingRouteHasPassword;
    $('route-auth-password').placeholder = state.editingRouteHasPassword
      ? 'Leave blank to keep existing password'
      : 'Enter password';

    updateRouteZimaosAuthVisibility();
    updateRouteAuthVisibility();
    updateRoutePreview();
    dialog.showModal();
  }

  async function handleQuickEnableApp(appId, buttonEl) {
    const app = state.discoveredApps.find((a) => a.app_id === appId);
    if (!app) return;

    if (buttonEl) buttonEl.disabled = true;
    try {
      const created = await apiFetch('/api/routes', {
        method: 'POST',
        body: {
          name: app.name,
          subdomain: app.suggested_subdomain || '',
          target: app.target,
          target_scheme: app.scheme || 'http',
          enabled: true,
          lan_only: false,
          websocket: true,
          basic_auth_enabled: false,
          app_id: app.app_id,
          sync_zimaos_url: true,
        },
      });
      showToast(`HTTPS enabled for ${app.name} (${created.url || created.fqdn}).`, 'success');
      await refreshAll({ silent: true });
    } catch (err) {
      showToast(`Could not enable HTTPS for ${app.name}: ${err.message}`, 'error', 7000);
      if (buttonEl) buttonEl.disabled = false;
    }
  }

  async function handleRouteFormSubmit(event) {
    event.preventDefault();
    setRouteDialogError('');

    const name = $('route-name').value.trim();
    const subdomain = $('route-subdomain').value.trim();
    const target = $('route-target').value.trim();
    const targetScheme = $('route-scheme').value;
    const enabled = $('route-enabled').checked;
    const lanOnly = $('route-lan-only').checked;
    const websocket = $('route-websocket').checked;
    const authEnabled = $('route-auth-enabled').checked;
    const authUser = $('route-auth-user').value.trim();
    const authPassword = $('route-auth-password').value;
    const clearPassword = $('route-clear-password').checked;
    const appId = $('route-app-id').value.trim() || null;

    if (!name) {
      setRouteDialogError('Service Name is required.');
      $('route-name').focus();
      return;
    }
    if (!target) {
      setRouteDialogError('Upstream Target (e.g. 127.0.0.1:8765) is required.');
      $('route-target').focus();
      return;
    }
    if (authEnabled) {
      if (!authUser) {
        setRouteDialogError('Basic Auth requires a username.');
        $('route-auth-user').focus();
        return;
      }
      const willHavePassword = Boolean(authPassword) || (state.editingRouteHasPassword && !clearPassword);
      if (!willHavePassword) {
        setRouteDialogError('Basic Auth requires a password.');
        $('route-auth-password').focus();
        return;
      }
    }

    const payload = {
      name,
      subdomain,
      target,
      target_scheme: targetScheme,
      enabled,
      lan_only: lanOnly,
      websocket,
      sync_zimaos_url: $('route-sync-zimaos-url').checked,
      require_zimaos_auth: Boolean(subdomain) && $('route-zimaos-auth').checked,
      zimaos_admin_only: $('route-zimaos-admin-only').checked,
      basic_auth_enabled: authEnabled,
      basic_auth_user: authUser,
      app_id: appId,
    };

    if (clearPassword && state.editingRouteId) {
      payload.clear_password = true;
    } else if (authPassword) {
      payload.basic_auth_password = authPassword;
    }

    const saveBtn = $('btn-save-route');
    saveBtn.disabled = true;

    try {
      const isEdit = Boolean(state.editingRouteId);
      const saved = isEdit
        ? await apiFetch(`/api/routes/${encodeURIComponent(state.editingRouteId)}`, {
            method: 'PUT',
            body: payload,
          })
        : await apiFetch('/api/routes', {
            method: 'POST',
            body: payload,
          });

      await closeDialogAnimated($('route-dialog'), 'saved');
      showToast(
        isEdit
          ? `Route "${saved.name}" updated (${saved.fqdn}).`
          : `Route "${saved.name}" created (${saved.url || saved.fqdn}).`,
        'success'
      );
      await refreshAll({ silent: true });
    } catch (err) {
      setRouteDialogError(err.message || 'Failed to save route.');
    } finally {
      saveBtn.disabled = false;
    }
  }

  async function handleToggleRoute(routeId, checkboxEl) {
    const newEnabled = checkboxEl.checked;
    checkboxEl.disabled = true;
    try {
      const updated = await apiFetch(`/api/routes/${encodeURIComponent(routeId)}`, {
        method: 'PUT',
        body: { enabled: newEnabled },
      });
      showToast(
        `${updated.name} ${updated.enabled ? 'enabled' : 'disabled'} in Caddy proxy.`,
        'info'
      );
      await refreshAll({ silent: true });
    } catch (err) {
      checkboxEl.checked = !newEnabled;
      showToast(`Failed to update route: ${err.message}`, 'error');
    } finally {
      checkboxEl.disabled = false;
    }
  }

  async function handleDeleteRoute(routeId) {
    const route = state.routes.find((r) => r.id === routeId);
    if (!route) return;

    const ok = await confirmAction({
      title: `Delete "${route.name}"?`,
      message: `This will remove the HTTPS route for ${route.fqdn} (${route.target_scheme}://${route.target}) and reload Caddy immediately.`,
      confirmLabel: 'Delete Route',
      danger: true,
    });
    if (!ok) return;

    try {
      await apiFetch(`/api/routes/${encodeURIComponent(routeId)}`, { method: 'DELETE' });
      showToast(`Deleted route "${route.name}".`, 'success');
      await refreshAll({ silent: true });
    } catch (err) {
      showToast(`Failed to delete route: ${err.message}`, 'error');
    }
  }

  async function handleSyncAppUrls() {
    const btn = $('btn-sync-app-urls');
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch('/api/apps/sync-urls', { method: 'POST' });
      const count = Array.isArray(res && res.synced) ? res.synced.length : 0;
      const errCount = Array.isArray(res && res.errors) ? res.errors.length : 0;
      if (errCount === 0) {
        showToast(`Synced ZimaOS Dashboard Web URLs for ${count} app${count === 1 ? '' : 's'}.`, 'success');
      } else {
        const firstErr = res.errors[0] && res.errors[0].error ? res.errors[0].error : 'Check Activity Logs';
        showToast(`Synced ${count} app(s) with ${errCount} error(s): ${firstErr}`, 'warning', 7000);
      }
      await refreshAll({ silent: true });
    } catch (err) {
      showToast(`Failed to sync ZimaOS Dashboard URLs: ${err.message}`, 'error', 7000);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function handleRestoreRouteUrl() {
    const appId = $('route-app-id').value.trim();
    if (!appId) return;
    const btn = $('btn-restore-route-url');
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch(`/api/apps/${encodeURIComponent(appId)}/restore-url`, { method: 'POST' });
      if (res && res.ok) {
        $('route-sync-zimaos-url').checked = false;
        showToast(res.message || `Restored local ZimaOS Web URL for ${appId}.`, 'info');
        await closeDialogAnimated($('route-dialog'), 'restored');
        await refreshAll({ silent: true });
      } else {
        showToast(`Restore failed: ${(res && res.error) || 'Unknown error'}`, 'error');
      }
    } catch (err) {
      showToast(`Restore failed: ${err.message}`, 'error');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  /* ========================================================================
     Settings Save, Discard & Token Clear
     ======================================================================== */

  async function handleSettingsSubmit(event) {
    event.preventDefault();
    const form = $('settings-form');
    const domain = $('cfg-domain').value.trim();

    if (!domain) {
      $('cfg-domain').setAttribute('aria-invalid', 'true');
      $('cfg-domain').focus();
      showToast('Base Domain is required.', 'error');
      return;
    }
    $('cfg-domain').removeAttribute('aria-invalid');

    const renewDays = Number($('cfg-renew-days').value);
    const propSecs = Number($('cfg-propagation').value);
    const httpPort = Number($('cfg-http-port').value);
    const httpsPort = Number($('cfg-https-port').value);
    const zimaosPort = Number($('cfg-zimaos-port').value);

    const acmePayload = {
      provider: $('cfg-provider').value,
      domain,
      include_wildcard: $('cfg-wildcard').checked,
      email: $('cfg-email').value.trim(),
      staging: $('cfg-staging').checked,
      auto_renew: $('cfg-auto-renew').checked,
      renew_before_days: Number.isFinite(renewDays) ? renewDays : 30,
      propagation_seconds: Number.isFinite(propSecs) ? propSecs : 60,
    };

    const newToken = $('cfg-dns-token').value.trim();
    if (newToken) {
      acmePayload.dns_token = newToken;
    }

    const payload = {
      acme: acmePayload,
      proxy: {
        enabled: $('cfg-proxy-enabled').checked,
        http_port: Number.isFinite(httpPort) ? httpPort : 80,
        https_port: Number.isFinite(httpsPort) ? httpsPort : 443,
        hsts_enabled: $('cfg-hsts').checked,
      },
      sync: {
        sync_zimaos_ssl: $('cfg-sync-zimaos').checked,
        sync_app_urls: $('cfg-sync-app-urls').checked,
        zimaos_ssl_port: Number.isFinite(zimaosPort) ? zimaosPort : 8443,
      },
    };

    const saveBtn = $('btn-save-settings');
    saveBtn.disabled = true;
    $('settings-status-msg').textContent = 'Saving settings…';

    try {
      const updated = await apiFetch('/api/config', {
        method: 'PUT',
        body: payload,
      });
      state.config = updated;
      renderSettingsForm(updated, { force: true });
      $('settings-status-msg').textContent = 'Settings saved.';
      showToast('Configuration saved successfully.', 'success');
      await refreshAll({ silent: true, forceConfig: true });
    } catch (err) {
      $('settings-status-msg').textContent = '';
      showToast(`Failed to save settings: ${err.message}`, 'error', 7000);
    } finally {
      saveBtn.disabled = false;
      void form;
    }
  }

  async function handleClearToken() {
    const ok = await confirmAction({
      title: 'Clear Stored DNS API Token?',
      message:
        'Removing the DNS token will disable DNS-01 certificate issuance and automatic renewal until a new token is entered.',
      confirmLabel: 'Clear Token',
      danger: true,
    });
    if (!ok) return;

    try {
      const updated = await apiFetch('/api/config', {
        method: 'PUT',
        body: { acme: { clear_token: true } },
      });
      state.config = updated;
      renderSettingsForm(updated, { force: true });
      showToast('DNS API token cleared.', 'info');
      await refreshAll({ silent: true });
    } catch (err) {
      showToast(`Failed to clear token: ${err.message}`, 'error');
    }
  }

  async function handleClearLogs() {
    const ok = await confirmAction({
      title: 'Clear Activity Logs?',
      message: 'This permanently deletes all stored ACME, sync, and reverse proxy log entries.',
      confirmLabel: 'Clear Logs',
      danger: true,
    });
    if (!ok) return;

    try {
      await apiFetch('/api/logs', { method: 'DELETE' });
      state.logs = [];
      renderLogs();
      showToast('Activity logs cleared.', 'success');
    } catch (err) {
      showToast(`Failed to clear logs: ${err.message}`, 'error');
    }
  }

  /* ========================================================================
     Password Visibility Toggles
     ======================================================================== */

  function wirePasswordToggle(buttonId, inputId, labelSubject) {
    const btn = $(buttonId);
    const input = $(inputId);
    if (!btn || !input) return;
    btn.addEventListener('click', () => {
      const showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      btn.setAttribute('aria-pressed', String(!showing));
      btn.setAttribute('aria-label', showing ? `Show ${labelSubject}` : `Hide ${labelSubject}`);
    });
  }

  /* ========================================================================
     Event Wiring & Boot
     ======================================================================== */

  function bindEvents() {
    // Theme & Topbar
    $('btn-theme-toggle').addEventListener('click', toggleTheme);
    window.addEventListener('storage', syncThemeFromStorage);
    $('btn-refresh').addEventListener('click', () => refreshAll({ silent: false }));
    $('btn-retry-api').addEventListener('click', () => refreshAll({ silent: false }));
    $('btn-go-settings').addEventListener('click', () => selectTab('settings', { moveFocus: true }));

    // KPI & Overview actions
    $('btn-issue-cert').addEventListener('click', handleIssueCert);
    $('btn-renew-cert').addEventListener('click', handleRenewCert);
    $('btn-sync-cert').addEventListener('click', handleSyncZimaos);
    $('btn-kpi-sync').addEventListener('click', handleSyncZimaos);
    $('btn-kpi-reload').addEventListener('click', handleReloadProxy);

    // Copy buttons (delegated)
    document.addEventListener('click', async (e) => {
      const btn = e.target.closest('.copy-btn');
      if (!btn) return;
      const targetEl = $(btn.dataset.copyTarget);
      if (!targetEl) return;
      const copied = await copyToClipboard(targetEl.textContent.trim());
      if (copied) {
        const orig = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(() => {
          btn.textContent = orig;
        }, 1400);
        showToast('Copied to clipboard.', 'info', 2500);
      } else {
        showToast('Unable to copy automatically — please select and copy manually.', 'warning');
      }
    });

    // Discovered apps actions
    $('btn-discover-apps').addEventListener('click', () => refreshAll({ silent: false }));
    $('discovered-apps-grid').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;
      if (action === 'quick-enable-app') {
        handleQuickEnableApp(btn.dataset.appId, btn);
      } else if (action === 'customize-app') {
        const app = state.discoveredApps.find((a) => a.app_id === btn.dataset.appId);
        if (app) openRouteDialog(app, false);
      } else if (action === 'edit-route') {
        const route = state.routes.find((r) => r.id === btn.dataset.routeId);
        if (route) openRouteDialog(route, true);
      }
    });

    // Routes table actions
    $('btn-sync-app-urls').addEventListener('click', handleSyncAppUrls);
    $('btn-restore-route-url').addEventListener('click', handleRestoreRouteUrl);
    $('btn-add-route').addEventListener('click', () => openRouteDialog(null, false));
    $('routes-tbody').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-action]');
      if (!btn) return;
      const { action, routeId } = btn.dataset;
      if (action === 'edit-route') {
        const route = state.routes.find((r) => r.id === routeId);
        if (route) openRouteDialog(route, true);
      } else if (action === 'delete-route') {
        handleDeleteRoute(routeId);
      }
    });
    $('routes-tbody').addEventListener('change', (e) => {
      const input = e.target.closest('input[data-action="toggle-route"]');
      if (!input) return;
      handleToggleRoute(input.dataset.routeId, input);
    });

    // Route modal dialog
    const routeDialog = $('route-dialog');
    $('btn-close-route-dialog').addEventListener('click', () => closeDialogAnimated(routeDialog, ''));
    $('btn-cancel-route-dialog').addEventListener('click', () => closeDialogAnimated(routeDialog, ''));
    routeDialog.addEventListener('cancel', (e) => {
      if (!supportsTopLayerExit()) {
        e.preventDefault();
        closeDialogAnimated(routeDialog, '');
      }
    });
    routeDialog.addEventListener('close', () => {
      routeDialog.returnValue = '';
      flushPendingToasts();
    });

    $('route-form').addEventListener('submit', handleRouteFormSubmit);
    $('route-subdomain').addEventListener('input', () => {
      updateRoutePreview();
      updateRouteZimaosAuthVisibility();
    });
    $('route-scheme').addEventListener('change', updateRoutePreview);
    $('route-target').addEventListener('input', updateRoutePreview);
    $('route-zimaos-auth').addEventListener('change', updateRouteZimaosAuthVisibility);
    $('route-auth-enabled').addEventListener('change', updateRouteAuthVisibility);
    wirePasswordToggle('btn-toggle-route-pw', 'route-auth-password', 'route password');

    // Confirmation dialog
    const confirmDialog = $('confirm-dialog');
    confirmDialog.addEventListener('cancel', (e) => {
      if (!supportsTopLayerExit()) {
        e.preventDefault();
        closeDialogAnimated(confirmDialog, 'cancel');
      }
    });
    confirmDialog.addEventListener('close', () => {
      const accepted = confirmDialog.returnValue === 'confirm';
      confirmDialog.returnValue = '';
      const resolver = state.confirmResolver;
      state.confirmResolver = null;
      if (resolver) resolver(accepted);
      flushPendingToasts();
    });

    // Settings form
    const settingsForm = $('settings-form');
    settingsForm.addEventListener('submit', handleSettingsSubmit);
    settingsForm.addEventListener('input', () => setSettingsDirty(true));
    settingsForm.addEventListener('change', () => setSettingsDirty(true));
    $('cfg-provider').addEventListener('change', updateProviderHints);
    $('cfg-domain').addEventListener('input', () => {
      $('cfg-domain').removeAttribute('aria-invalid');
      updateWildcardPreview();
    });
    $('btn-discard-settings').addEventListener('click', () => {
      renderSettingsForm(state.config, { force: true });
      showToast('Unsaved changes discarded.', 'info', 2500);
    });
    $('btn-clear-token').addEventListener('click', handleClearToken);
    wirePasswordToggle('btn-toggle-token', 'cfg-dns-token', 'DNS token');

    // Logs toolbar
    $('log-level-filter').addEventListener('change', renderLogs);
    $('log-search-input').addEventListener('input', renderLogs);
    $('btn-refresh-logs').addEventListener('click', () => refreshAll({ silent: false }));
    $('btn-clear-logs').addEventListener('click', handleClearLogs);

    // Pause/resume polling on visibility changes
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && !isAnyModalOpen() && !isUserEditingInput()) {
        refreshAll({ silent: true });
      }
    });
  }

  function init() {
    installClosedByFallback();
    initTabs();
    bindEvents();
    refreshAll({ silent: true, forceConfig: true });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
