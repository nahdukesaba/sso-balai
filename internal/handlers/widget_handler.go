package handlers

import (
	"fmt"
	"strings"

	"github.com/gofiber/fiber/v2"

	"github.com/nahdukesaba/sso-balai/internal/models"
)

type publicAppItem struct {
	Code      string `json:"code"`
	Name      string `json:"name"`
	LaunchURL string `json:"launchUrl"`
	LogoURL   string `json:"logoUrl"`
}

func isLocalHostname(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx >= 0 {
		h = h[:idx]
	}
	return h == "localhost" || h == "127.0.0.1"
}

func requestOrigin(c *fiber.Ctx) string {
	scheme := c.Protocol()
	if xfProto := strings.TrimSpace(c.Get("X-Forwarded-Proto")); xfProto != "" {
		scheme = strings.Split(xfProto, ",")[0]
	}
	return fmt.Sprintf("%s://%s", scheme, c.Hostname())
}

// DefaultLogoPNG serves the default BP3KP logo for applications without a custom logo.
func (h *BrowserSSOHandler) DefaultLogoPNG(c *fiber.Ctx) error {
	c.Set("Access-Control-Allow-Origin", "*")
	c.Set(fiber.HeaderCacheControl, "public, max-age=86400")
	c.Set(fiber.HeaderContentType, "image/png")
	return c.Send(accountPortalLogoPNG)
}

func setWidgetCORSHeaders(c *fiber.Ctx) {
	origin := strings.TrimSpace(c.Get("Origin"))
	if origin != "" {
		c.Set("Access-Control-Allow-Origin", origin)
		c.Set("Access-Control-Allow-Credentials", "true")
		c.Set("Vary", "Origin")
	} else {
		c.Set("Access-Control-Allow-Origin", "*")
	}
	c.Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	c.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept")
}

func (h *BrowserSSOHandler) resolveAuthenticatedWidgetIdentity(c *fiber.Ctx) *models.Identity {
	if h == nil {
		return nil
	}
	if h.service != nil {
		if browserToken := strings.TrimSpace(c.Cookies(browserSSOSessionCookie)); browserToken != "" {
			if identity, err := h.service.ResolveBrowserIdentity(c.UserContext(), browserToken); err == nil && identity != nil && identity.User != nil {
				if uid := strings.TrimSpace(identity.User.ID); uid != "" {
					return identity
				}
			}
		}
	}
	if h.authService != nil {
		parts := strings.Fields(strings.TrimSpace(c.Get(fiber.HeaderAuthorization)))
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && strings.TrimSpace(parts[1]) != "" {
			if identity, err := h.authService.AuthenticateAccessToken(c.UserContext(), parts[1]); err == nil && identity != nil && identity.User != nil {
				if uid := strings.TrimSpace(identity.User.ID); uid != "" {
					return identity
				}
			}
		}
	}
	return nil
}

// PublicApps returns active applications with launch URLs and logos that the authenticated user is approved to access.
func (h *BrowserSSOHandler) PublicApps(c *fiber.Ctx) error {
	setWidgetCORSHeaders(c)
	c.Set(fiber.HeaderCacheControl, "private, no-store")
	if c.Method() == fiber.MethodOptions {
		return c.SendStatus(fiber.StatusNoContent)
	}

	identity := h.resolveAuthenticatedWidgetIdentity(c)
	if identity == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":          "unauthorized",
			"message":        "Autentikasi diperlukan untuk memuat daftar aplikasi.",
			"defaultLogoUrl": requestOrigin(c) + "/widget/default-logo.png",
			"apps":           []publicAppItem{},
		})
	}
	appUserID := strings.TrimSpace(identity.User.ID)

	defaultLogo := requestOrigin(c) + "/widget/default-logo.png"
	localDev := isLocalHostname(c.Hostname())
	var items []publicAppItem
	if h != nil && h.adminRepo != nil {
		apps, err := h.adminRepo.ListApprovedUserApplications(c.UserContext(), appUserID)
		if err == nil {
			for _, a := range apps {
				if !a.IsActive {
					continue
				}
				var launchURL string
				if localDev && h.portalService != nil {
					launchURL = strings.TrimSpace(h.portalService.ConfiguredLaunchURL(a.Code))
				}
				if launchURL == "" {
					launchURL = strings.TrimSpace(a.LaunchURL)
				}
				if launchURL == "" && h.portalService != nil {
					launchURL = strings.TrimSpace(h.portalService.ConfiguredLaunchURL(a.Code))
				}
				if launchURL == "" {
					continue
				}
				logo := strings.TrimSpace(a.LogoURL)
				if logo == "" {
					logo = defaultLogo
				}
				items = append(items, publicAppItem{
					Code:      a.Code,
					Name:      a.Name,
					LaunchURL: launchURL,
					LogoURL:   logo,
				})
			}
		}
	} else if h != nil && h.portalService != nil {
		for _, card := range h.portalService.UserApplications(c.UserContext(), appUserID) {
			if !card.Launchable {
				continue
			}
			launchURL := strings.TrimSpace(h.portalService.ConfiguredLaunchURL(card.Code))
			if launchURL == "" {
				launchURL = strings.TrimSpace(card.LaunchURL)
			}
			if launchURL == "" {
				continue
			}
			items = append(items, publicAppItem{
				Code:      card.Code,
				Name:      card.Name,
				LaunchURL: launchURL,
				LogoURL:   defaultLogo,
			})
		}
	}
	if items == nil {
		items = []publicAppItem{}
	}
	return c.JSON(fiber.Map{
		"defaultLogoUrl":     defaultLogo,
		"profileComplete":    identity.Pegawai.IsProfileComplete(),
		"completeProfileUrl": "/lengkapi-data",
		"apps":               items,
	})
}

// AppSwitcherWidgetJS serves the universal <bp3kp-app-switcher> Web Component.
func (h *BrowserSSOHandler) AppSwitcherWidgetJS(c *fiber.Ctx) error {
	c.Set("Access-Control-Allow-Origin", "*")
	c.Set(fiber.HeaderCacheControl, "public, max-age=300")
	c.Set(fiber.HeaderContentType, "application/javascript; charset=utf-8")
	return c.SendString(strings.ReplaceAll(appSwitcherWidgetScript, "__DEFAULT_SSO_ORIGIN__", requestOrigin(c)))
}

const appSwitcherWidgetScript = `(function(){
  if (typeof window === 'undefined' || !window.customElements || customElements.get('bp3kp-app-switcher')) return;

  var scriptEl = document.currentScript;
  var detectedOrigin = '__DEFAULT_SSO_ORIGIN__';
  if (scriptEl && scriptEl.src) {
    try { detectedOrigin = new URL(scriptEl.src).origin; } catch (_) {}
  }

  function esc(s) {
    return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }

  class Bp3kpAppSwitcher extends HTMLElement {
    static get observedAttributes() {
      return ['sso-url', 'current-app', 'apps-endpoint', 'access-token', 'apps-json', 'profile-complete'];
    }

    constructor() {
      super();
      this.attachShadow({ mode: 'open' });
      this._open = false;
      this._apps = null;
      this._defaultLogo = null;
      this._unauthorized = false;
      this._profileCheckVersion = 0;
      this._promptHost = null;
      this._promptRoot = null;
      this._promptSessionKey = 'true';
      this._onDocClick = this._handleDocClick.bind(this);
      this._onKeyDown = this._handleKeyDown.bind(this);
      this._onViewportChange = this._positionPanel.bind(this);
    }

    attributeChangedCallback(name, oldVal, newVal) {
      if (oldVal === newVal) return;
      this._apps = null;
      this._unauthorized = false;
      if (this._open) this._loadApps();
      if (this.isConnected) this._checkProfileStatus();
    }

    connectedCallback() {
      this._render();
      document.addEventListener('click', this._onDocClick);
      document.addEventListener('keydown', this._onKeyDown);
      window.addEventListener('resize', this._onViewportChange);
      window.addEventListener('scroll', this._onViewportChange, true);
      if (window.visualViewport) {
        window.visualViewport.addEventListener('resize', this._onViewportChange);
        window.visualViewport.addEventListener('scroll', this._onViewportChange);
      }
      this._checkProfileStatus();
    }

    disconnectedCallback() {
      this._profileCheckVersion++;
      this._removeProfilePrompt();
      document.removeEventListener('click', this._onDocClick);
      document.removeEventListener('keydown', this._onKeyDown);
      window.removeEventListener('resize', this._onViewportChange);
      window.removeEventListener('scroll', this._onViewportChange, true);
      if (window.visualViewport) {
        window.visualViewport.removeEventListener('resize', this._onViewportChange);
        window.visualViewport.removeEventListener('scroll', this._onViewportChange);
      }
    }

    _ssoBase() {
      return (this.getAttribute('sso-url') || detectedOrigin).replace(/\/+$/, '');
    }

    _appsEndpoint() {
      var custom = (this.getAttribute('apps-endpoint') || '').trim();
      if (custom) return custom;
      return this._ssoBase() + '/api/v1/auth/apps';
    }

    _requestOptions() {
      var token = (this.getAttribute('access-token') || '').trim();
      var headers = { 'Accept': 'application/json' };
      if (token) headers['Authorization'] = 'Bearer ' + token;
      return { credentials: 'include', headers: headers };
    }

    _profileAttributeValue() {
      var value = (this.getAttribute('profile-complete') || '').trim().toLowerCase();
      if (value === 'true') return true;
      if (value === 'false') return false;
      return null;
    }

    _checkProfileStatus() {
      var self = this;
      var version = ++this._profileCheckVersion;
      var explicit = this._profileAttributeValue();

      function readJson(response) {
        if (!response.ok) return null;
        return response.json().catch(function(){ return null; });
      }

      var sessionPromise = fetch(self._ssoBase() + '/api/v1/auth/sso/session', self._requestOptions())
        .then(readJson)
        .catch(function(){ return null; });

      var appsPromise = typeof explicit === 'boolean'
        ? Promise.resolve(null)
        : fetch(this._appsEndpoint(), this._requestOptions())
            .then(readJson)
            .catch(function(){ return null; });

      Promise.all([appsPromise, sessionPromise]).then(function(results){
        if (version !== self._profileCheckVersion) return;
        var appsData = results[0];
        var sessionData = results[1];
        var profileComplete = typeof explicit === 'boolean'
          ? explicit
          : (appsData && typeof appsData.profileComplete === 'boolean' ? appsData.profileComplete : null);
        if (typeof profileComplete !== 'boolean' && sessionData && typeof sessionData.profileComplete === 'boolean') {
          profileComplete = sessionData.profileComplete;
        }
        if (typeof profileComplete !== 'boolean') return;
        var sid = (sessionData && typeof sessionData.sid === 'string' && sessionData.sid.trim())
          || (appsData && typeof appsData.sid === 'string' && appsData.sid.trim())
          || '';
        var sessionKey = sid ? ('sid:' + sid) : 'true';
        self._syncProfilePrompt(profileComplete, sessionKey);
      });
    }

    _profilePromptDismissed(sessionKey) {
      try {
        var saved = window.sessionStorage.getItem('bp3kp-sso-profile-prompt-dismissed');
        return saved === (sessionKey || 'true');
      } catch (_) {
        return false;
      }
    }

    _dismissProfilePrompt() {
      try {
        window.sessionStorage.setItem('bp3kp-sso-profile-prompt-dismissed', this._promptSessionKey || 'true');
      } catch (_) {}
      this._removeProfilePrompt();
    }

    _removeProfilePrompt() {
      if (this._promptHost && this._promptHost.parentNode) {
        this._promptHost.remove();
      }
      this._promptHost = null;
      this._promptRoot = null;
    }

    _syncProfilePrompt(profileComplete, sessionKey) {
      this._promptSessionKey = sessionKey || 'true';
      if (profileComplete || this._profilePromptDismissed(this._promptSessionKey)) {
        this._removeProfilePrompt();
        return;
      }
      if (document.getElementById('bp3kp-profile-prompt-host')) return;

      var href = this._ssoBase() + '/lengkapi-data?return_to=' + encodeURIComponent(window.location.href);
      var host = document.createElement('div');
      host.id = 'bp3kp-profile-prompt-host';
      var root = host.attachShadow({ mode: 'open' });
      root.innerHTML = '<style>'
        + ':host{all:initial;font-family:system-ui,-apple-system,"Segoe UI",Roboto,Inter,sans-serif}'
        + '.profile-overlay{position:fixed;inset:0;width:100vw;height:100dvh;z-index:2147483647;display:grid;place-items:center;box-sizing:border-box;padding:1rem;background:rgba(15,23,42,.62)}'
        + '.profile-dialog{box-sizing:border-box;width:min(30rem,100%);padding:1.5rem;border:1px solid #cbd5e1;border-radius:1rem;background:#fff;color:#0f172a;box-shadow:0 24px 64px rgba(15,23,42,.28);text-align:left}'
        + '.profile-dialog h2{margin:0;font-size:1.2rem;line-height:1.35;color:#0f172a}'
        + '.profile-dialog p{margin:.7rem 0 0;font-size:.9rem;line-height:1.6;color:#475569}'
        + '.profile-actions{display:flex;justify-content:flex-end;gap:.65rem;margin-top:1.3rem}'
        + '.profile-later,.profile-cta{box-sizing:border-box;display:inline-flex;align-items:center;justify-content:center;min-height:2.55rem;padding:.6rem .9rem;border-radius:.65rem;font:inherit;font-size:.85rem;font-weight:700;text-decoration:none;cursor:pointer}'
        + '.profile-later{border:1px solid #cbd5e1;background:#fff;color:#334155}'
        + '.profile-later:hover{background:#f8fafc;border-color:#94a3b8}'
        + '.profile-cta{border:1px solid #0b5d78;background:#0b5d78;color:#fff}'
        + '.profile-cta:hover{background:#084b61;border-color:#084b61}'
        + '.profile-later:focus-visible,.profile-cta:focus-visible{outline:3px solid #7dd3fc;outline-offset:2px}'
        + '@media(max-width:420px){.profile-dialog{padding:1.2rem}.profile-actions{flex-direction:column-reverse}.profile-later,.profile-cta{width:100%}}'
        + '</style>'
        + '<div id="profile-prompt" class="profile-overlay">'
        + '<section class="profile-dialog" role="dialog" aria-modal="true" aria-labelledby="profile-title" aria-describedby="profile-copy">'
        + '<h2 id="profile-title">Lengkapi Data Pegawai di SSO</h2>'
        + '<p id="profile-copy">Data NIP/NIK, Golongan, dan No. HP Anda belum lengkap. Lengkapi data agar profil tetap seragam di semua aplikasi.</p>'
        + '<div class="profile-actions">'
        + '<button id="profile-later" class="profile-later" type="button">Nanti Saja</button>'
        + '<a class="profile-cta" href="' + esc(href) + '">Lengkapi di SSO</a>'
        + '</div></section></div>';
      (document.body || document.documentElement).appendChild(host);
      this._promptHost = host;
      this._promptRoot = root;

      var self = this;
      var later = root.getElementById('profile-later');
      later.addEventListener('click', function(){ self._dismissProfilePrompt(); });
      setTimeout(function(){ if (later && later.isConnected) later.focus(); }, 0);
    }

    _handleDocClick(e) {
      if (!this._open) return;
      if (e.composedPath && e.composedPath().indexOf(this) !== -1) return;
      this._open = false;
      this._syncPanel();
    }

    _handleKeyDown(e) {
      var prompt = this._promptRoot ? this._promptRoot.getElementById('profile-prompt') : null;
      if (prompt && e.key === 'Tab') {
        var focusable = prompt.querySelectorAll('button, a[href]');
        var first = focusable[0];
        var last = focusable[focusable.length - 1];
        var active = this._promptRoot.activeElement;
        if (e.shiftKey && active === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && active === last) {
          e.preventDefault();
          first.focus();
        }
        return;
      }
      if (this._open && e.key === 'Escape') {
        this._open = false;
        this._syncPanel();
      }
    }

    _toggle() {
      this._open = !this._open;
      this._syncPanel();
      if (this._open && !this._apps) this._loadApps();
    }

    _syncPanel() {
      var panel = this.shadowRoot.getElementById('panel');
      var btn = this.shadowRoot.getElementById('trigger');
      if (panel) {
        if (!this._open && panel.hidePopover && panel.matches(':popover-open')) panel.hidePopover();
        panel.hidden = !this._open;
        if (this._open) {
          if (panel.showPopover && !panel.matches(':popover-open')) panel.showPopover();
          this._positionPanel();
        }
      }
      if (btn) btn.setAttribute('aria-expanded', this._open ? 'true' : 'false');
    }

    _positionPanel() {
      if (!this._open) return;
      var panel = this.shadowRoot.getElementById('panel');
      var trigger = this.shadowRoot.getElementById('trigger');
      if (!panel || !trigger) return;
      var viewport = window.visualViewport;
      var width = viewport ? viewport.width : document.documentElement.clientWidth;
      var height = viewport ? viewport.height : window.innerHeight;
      var x = viewport ? viewport.offsetLeft : 0;
      var y = viewport ? viewport.offsetTop : 0;
      var rect = trigger.getBoundingClientRect();
      var gap = 8;
      panel.style.maxHeight = Math.max(0, height - gap * 2) + 'px';
      panel.style.width = Math.min(360, Math.max(0, width - gap * 2)) + 'px';
      var size = panel.getBoundingClientRect();
      var below = Math.max(0, y + height - rect.bottom - gap * 2);
      var above = Math.max(0, rect.top - y - gap * 2);
      var openBelow = below >= size.height || below >= above;
      panel.style.maxHeight = Math.min(height - gap * 2, openBelow ? below : above) + 'px';
      size = panel.getBoundingClientRect();
      var left = this.getAttribute('align') === 'left' ? rect.left : rect.right - size.width;
      panel.style.left = Math.max(x + gap, Math.min(left, x + width - size.width - gap)) + 'px';
      var top = openBelow ? rect.bottom + gap : rect.top - size.height - gap;
      panel.style.top = Math.max(y + gap, Math.min(top, y + height - size.height - gap)) + 'px';
    }

    _loadApps() {
      var self = this;
      var grid = this.shadowRoot.getElementById('grid');
      var inlineJson = (this.getAttribute('apps-json') || '').trim();
      if (inlineJson) {
        try {
          var parsed = JSON.parse(inlineJson);
          self._apps = Array.isArray(parsed) ? parsed : (Array.isArray(parsed.apps) ? parsed.apps : []);
          self._defaultLogo = (parsed && parsed.defaultLogoUrl) || (self._ssoBase() + '/widget/default-logo.png');
          self._unauthorized = false;
          self._renderGrid();
          return;
        } catch (_) {}
      }
      if (grid) grid.innerHTML = '<div class="loading">Memuat aplikasi...</div>';
      fetch(this._appsEndpoint(), this._requestOptions())
        .then(function(r){
          if (r.status === 401 || r.status === 403) {
            self._unauthorized = true;
            self._apps = [];
            return null;
          }
          return r.json();
        })
        .then(function(data){
          if (!data) {
            self._renderGrid();
            return;
          }
          self._unauthorized = false;
          self._apps = Array.isArray(data.apps) ? data.apps : (Array.isArray(data.data) ? data.data : []);
          self._defaultLogo = data.defaultLogoUrl || (self._ssoBase() + '/widget/default-logo.png');
          self._renderGrid();
        })
        .catch(function(){
          if (grid) grid.innerHTML = '<div class="loading">Gagal memuat daftar aplikasi.</div>';
        });
    }

    _renderGrid() {
      var grid = this.shadowRoot.getElementById('grid');
      if (!grid) return;
      if (this._unauthorized) {
        grid.innerHTML = '<div class="loading">Silakan masuk dan pastikan akses aplikasi telah disetujui.</div>';
        return;
      }
      var current = (this.getAttribute('current-app') || '').toLowerCase();
      var base = this._ssoBase();
      var isLocalUrl = function(u){ return /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(String(u || '')); };
      var isLocalBase = isLocalUrl(base);
      var fallbackLogo = this._defaultLogo || (base + '/widget/default-logo.png');
      var html = '';
      var apps = this._apps || [];
      for (var i = 0; i < apps.length; i++) {
        var a = apps[i];
        if (a && a.launchable === false) continue;
        var launchHref = (a && a.launchUrl) || '';
        if (!launchHref) continue;
        if (launchHref.charAt(0) === '/') launchHref = base + launchHref;
        var managedApp = a && ['silapet', 'klinik_pkp', 'arsiparis', 'kompu', 'sijabu'].indexOf(a.code) !== -1;
        if (managedApp || (isLocalBase && !isLocalUrl(launchHref) && a && a.code)) {
          launchHref = base + '/portal/launch?app=' + encodeURIComponent(a.code);
        }
        var logo = a.logoUrl || fallbackLogo;
        var isCurrent = current && String(a.code || '').toLowerCase() === current;
        html += '<a class="tile' + (isCurrent ? ' current' : '') + '" href="' + esc(launchHref) + '" target="_blank" rel="noopener">'
          + '<span class="logo-box"><img src="' + esc(logo) + '" alt="' + esc(a.name) + '" loading="lazy"></span>'
          + '<span class="tile-label">' + esc(a.name) + '</span>'
          + '</a>';
      }
      html += '<a class="tile" href="' + esc(base + '/') + '" target="_blank" rel="noopener">'
        + '<span class="logo-box"><img src="' + esc(fallbackLogo) + '" alt="Akun SSO" loading="lazy"></span>'
        + '<span class="tile-label">Akun SSO</span>'
        + '</a>';
      grid.innerHTML = html;
      var imgs = grid.querySelectorAll('img');
      for (var j = 0; j < imgs.length; j++) {
        imgs[j].addEventListener('error', function(){
          if (this.src !== fallbackLogo) this.src = fallbackLogo;
        });
      }
      this._positionPanel();
    }

    _render() {
      var label = this.getAttribute('label') || '';
      var base = this._ssoBase();
      this.shadowRoot.innerHTML = '<style>'
        + ':host{position:relative;display:inline-block;font-family:system-ui,-apple-system,"Segoe UI",Roboto,Inter,sans-serif}'
        + '.trigger{display:inline-flex;align-items:center;gap:.45rem;padding:.45rem .65rem;border-radius:.65rem;border:1px solid #cbd5e1;background:#ffffff;color:#0f172a;font:inherit;font-size:.84rem;font-weight:600;cursor:pointer;box-shadow:0 1px 2px rgba(15,23,42,.06);transition:background .15s,border-color .15s}'
        + '.trigger:hover{background:#f1f5f9;border-color:#94a3b8}'
        + '.trigger svg{width:1.1rem;height:1.1rem;flex-shrink:0;color:#0b5d78}'
        + '.panel{position:fixed;inset:auto;margin:0;box-sizing:border-box;width:min(22.5rem,calc(100vw - 1rem));max-height:calc(100dvh - 1rem);overflow-y:auto;overscroll-behavior:contain;background:#ffffff;border:1px solid #e2e8f0;border-radius:1rem;padding:1rem;box-shadow:0 20px 45px rgba(15,23,42,.15);z-index:9999;color:#0f172a}'
        + '.panel[hidden]{display:none}'
        + '.head{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.5rem;padding:0 .15rem .75rem;border-bottom:1px solid #f1f5f9;margin-bottom:.75rem}'
        + '.title{font-size:.74rem;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:#64748b}'
        + '.portal-link{font-size:.8rem;font-weight:600;color:#0b5d78;text-decoration:none}'
        + '.portal-link:hover{text-decoration:underline}'
        + '.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.55rem}'
        + '.tile{display:flex;flex-direction:column;align-items:center;gap:.42rem;text-decoration:none;color:#0f172a;padding:.6rem .35rem;border-radius:.75rem;border:1px solid transparent;transition:background .15s,border-color .15s,transform .12s}'
        + '.tile:hover{background:#f8fafc;border-color:#e2e8f0;transform:translateY(-1px)}'
        + '.tile.current{background:#e0f2fe;border-color:#bae6fd}'
        + '.logo-box{width:2.9rem;height:2.9rem;border-radius:.75rem;background:#f8fafc;border:1px solid #e2e8f0;display:grid;place-items:center;padding:.35rem;overflow:hidden}'
        + '.logo-box img{width:100%;height:100%;object-fit:contain;display:block}'
        + '.tile-label{font-size:.77rem;font-weight:600;line-height:1.2;text-align:center;word-break:break-word;color:#1e293b}'
        + '.loading{grid-column:1/-1;text-align:center;font-size:.82rem;color:#64748b;padding:1.25rem 0}'
        + '.trigger:focus-visible,.tile:focus-visible,.portal-link:focus-visible{outline:2px solid #0b5d78;outline-offset:2px}'
        + '@media(max-width:320px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.panel{padding:.75rem}}'
        + '@media(pointer:coarse){.trigger{min-width:44px;min-height:44px;justify-content:center}.portal-link{min-height:44px;display:inline-flex;align-items:center}}'
        + '@media(prefers-reduced-motion:reduce){.trigger,.tile{transition:none}.tile:hover{transform:none}}'
        + '</style>'
        + '<button id="trigger" class="trigger" type="button" aria-haspopup="true" aria-expanded="false" title="Aplikasi BP3KP">'
        + '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="5" r="2"/><circle cx="12" cy="5" r="2"/><circle cx="19" cy="5" r="2"/><circle cx="5" cy="12" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="19" cy="12" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="12" cy="19" r="2"/><circle cx="19" cy="19" r="2"/></svg>'
        + (label ? '<span>' + esc(label) + '</span>' : '')
        + '</button>'
        + '<div id="panel" class="panel" popover="manual" hidden>'
        + '<div class="head"><span class="title">Aplikasi BP3KP</span><a class="portal-link" href="' + esc(base + '/') + '" target="_blank" rel="noopener">Portal SSO &#8599;</a></div>'
        + '<div id="grid" class="grid"></div>'
        + '</div>';
      var self = this;
      this.shadowRoot.getElementById('trigger').addEventListener('click', function(e){
        e.stopPropagation();
        self._toggle();
      });
    }
  }

  customElements.define('bp3kp-app-switcher', Bp3kpAppSwitcher);
})();
`
