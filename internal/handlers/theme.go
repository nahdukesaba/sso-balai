package handlers

import (
	"fmt"
	"strings"
)

const themeToggleButton = `<button type="button" class="theme-toggle" id="theme-toggle" aria-label="Ganti tema tampilan" title="Mode Malam / Terang">` +
	`<svg class="icon-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>` +
	`<svg class="icon-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>` +
	`</button>`

const themeInitJS = `(function(){var key='sso_balai_theme',root=document.documentElement;function readCookie(){var m=document.cookie.match(/(?:^|;\s*)sso_balai_theme=(dark|light)(?:;|$)/);return m?m[1]:'';}function writeCookie(v){document.cookie=key+'='+v+'; path=/; max-age=31536000; SameSite=Lax';}function apply(t){if(t==='dark'||t==='light')root.setAttribute('data-theme',t);else root.removeAttribute('data-theme');}var s=readCookie();if(s)apply(s);function init(){var btn=document.getElementById('theme-toggle');if(!btn)return;function isDark(){var c=root.getAttribute('data-theme');return c==='dark'||(c!=='light'&&window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches);}function sync(){var d=isDark();btn.setAttribute('aria-label',d?'Aktifkan mode terang':'Aktifkan mode malam');btn.setAttribute('title',d?'Mode Terang':'Mode Malam');btn.setAttribute('aria-pressed',d?'true':'false');}sync();btn.addEventListener('click',function(){var n=isDark()?'light':'dark';apply(n);writeCookie(n);sync();});}if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();})();`

func themeScriptTag(nonce string) string {
	if nonce == "" {
		return `<script>` + themeInitJS + `</script>`
	}
	return fmt.Sprintf(`<script nonce="%s">%s</script>`, nonce, themeInitJS)
}

const themeToggleCSS = `.theme-toggle{display:inline-flex;align-items:center;justify-content:center;width:2.15rem;height:2.15rem;padding:0;border:1px solid var(--line);border-radius:.6rem;background:var(--surface);color:var(--muted);cursor:pointer;flex-shrink:0;transition:background .15s ease,color .15s ease,border-color .15s ease}` +
	`.theme-toggle:hover{color:var(--ink);border-color:var(--line-strong,#94a3b8);background:var(--surface-2,#f1f5f9)}` +
	`.theme-toggle:focus-visible{outline:2px solid var(--accent);outline-offset:2px}` +
	`.theme-toggle svg{width:1.05rem;height:1.05rem;display:block}` +
	`.theme-toggle .icon-sun{display:none}` +
	`.theme-toggle .icon-moon{display:block}`

var themeDarkCSS = buildDarkCSS([][2]string{
	{":root", `color-scheme:dark;--bg:#0b1120;--surface:#111827;--surface-2:#1e293b;--ink:#f1f5f9;--muted:#94a3b8;--line:#1e293b;--line-strong:#334155;--accent:#0284c7;--accent-hover:#0369a1;--accent-ink:#38bdf8;--accent-soft:rgba(14,165,233,.15);--shadow:0 1px 2px rgba(0,0,0,.35),0 12px 30px -8px rgba(0,0,0,.55);--v2-bg:#0b1120;--v2-surface:#111827;--v2-ink:#f1f5f9;--v2-muted:#94a3b8;--v2-line:#1e293b;--v2-teal:#0284c7;--v2-teal-soft:rgba(14,165,233,.16);--v2-ok:#34d399;--v2-ok-bg:rgba(16,185,129,.14);--v2-warn:#fbbf24;--v2-warn-bg:rgba(245,158,11,.14);--v2-danger:#f87171;--v2-danger-bg:rgba(239,68,68,.14)`},
	{".theme-toggle .icon-sun", `display:block`},
	{".theme-toggle .icon-moon", `display:none`},
	{"body", `background:radial-gradient(60rem 36rem at 12% -8%,rgba(14,165,233,.16),transparent 60%),radial-gradient(50rem 32rem at 92% 0%,rgba(201,180,120,.10),transparent 55%),#0b1120;color:var(--ink)`},
	{".topbar", `background:rgba(15,23,42,.86);border-bottom-color:var(--line)`},
	{".user-chip", `background:var(--surface-2);border-color:var(--line-strong);color:var(--ink)`},
	{".avatar", `background:var(--accent-soft);color:var(--accent-ink)`},
	{".hero-badge", `background:var(--surface-2);border-color:var(--line-strong);color:var(--accent-ink)`},
	{".pending-box", `background:linear-gradient(135deg,rgba(14,165,233,.14),var(--surface));border-color:rgba(56,189,248,.3)`},
	{".card:hover", `border-color:var(--line-strong)`},
	{".app-tile", `background:linear-gradient(135deg,rgba(14,165,233,.18),rgba(15,23,42,.85));border-color:rgba(56,189,248,.28);color:var(--accent-ink)`},
	{".status.status-active,.status.status-approved", `background:rgba(16,185,129,.15);color:#34d399;border-color:rgba(52,211,153,.3)`},
	{".status.status-active .status-dot,.status.status-approved .status-dot", `background:#34d399;box-shadow:0 0 0 2px rgba(52,211,153,.22)`},
	{".status.status-pending", `background:rgba(245,158,11,.15);color:#fbbf24;border-color:rgba(251,191,36,.3)`},
	{".status.status-pending .status-dot", `background:#fbbf24;box-shadow:0 0 0 2px rgba(251,191,36,.22)`},
	{".status.status-rejected", `background:rgba(239,68,68,.15);color:#f87171;border-color:rgba(248,113,113,.3)`},
	{".status.status-rejected .status-dot", `background:#f87171;box-shadow:0 0 0 2px rgba(248,113,113,.22)`},
	{".status.status-disabled", `background:rgba(148,163,184,.14);color:#94a3b8;border-color:rgba(148,163,184,.28)`},
	{".status.status-disabled .status-dot,.status.status-none .status-dot", `background:#64748b;box-shadow:0 0 0 2px rgba(100,116,139,.25)`},
	{".status.status-none", `background:rgba(148,163,184,.1);color:#94a3b8;border-color:var(--line-strong)`},
	{".no-launch-hint", `background:var(--surface-2);border-color:var(--line-strong)`},
	{".icon-badge.danger", `background:rgba(239,68,68,.15);border-color:rgba(248,113,113,.3);color:#f87171`},
	{".icon-badge.warning", `background:rgba(245,158,11,.15);border-color:rgba(251,191,36,.3);color:#fbbf24`},
	{".icon-badge.success", `background:rgba(16,185,129,.15);border-color:rgba(52,211,153,.3);color:#34d399`},
	{".icon-badge.info", `background:rgba(14,165,233,.15);border-color:rgba(56,189,248,.3);color:#38bdf8`},
	{".button.secondary", `background:var(--surface-2);border-color:var(--line-strong);color:var(--ink)`},
	{".button.secondary:hover", `background:#293548;border-color:#475569`},
	{".notice-box", `background:rgba(245,158,11,.12);border-color:rgba(251,191,36,.3);color:#fde68a`},
	{".notice-box strong", `color:#fbbf24`},
	{"input,select,textarea", `background:#0f172a;border-color:var(--line-strong);color:var(--ink)`},
	{"input::placeholder,textarea::placeholder", `color:#64748b`},
	{"input:focus,select:focus,textarea:focus", `border-color:var(--accent-ink);box-shadow:0 0 0 3px rgba(56,189,248,.18)`},
	{"input:disabled", `background:#1e293b;color:#64748b`},
	{".pw-toggle", `color:var(--muted)`},
	{".pw-toggle:hover", `color:var(--ink);background:var(--surface-2)`},
	{".error", `background:rgba(239,68,68,.14);border-color:rgba(248,113,113,.3);color:#fca5a5`},
	{".footer-link", `color:var(--accent-ink)`},
	{".portal-foot", `color:var(--muted)`},
	{".denied-badge", `background:rgba(239,68,68,.15);color:#f87171;border-color:rgba(248,113,113,.3)`},
	{"#message", `background:rgba(14,165,233,.14);border-color:rgba(56,189,248,.3);color:var(--accent-ink)`},
	{"#message.is-error", `background:rgba(239,68,68,.14);border-color:rgba(248,113,113,.3);color:#fca5a5`},
	{"#message.is-success", `background:rgba(16,185,129,.14);border-color:rgba(52,211,153,.3);color:#6ee7b7`},
	{".v2-card", `background:var(--surface);border-color:var(--line)`},
	{".v2-card-head,.v2-card-foot", `background:#0f172a;border-color:var(--line)`},
	{".v2-sec-title", `border-bottom-color:var(--line)`},
	{".v2-tag.ok", `background:rgba(16,185,129,.15);color:#34d399;border-color:rgba(52,211,153,.3)`},
	{".v2-tag.warn", `background:rgba(245,158,11,.15);color:#fbbf24;border-color:rgba(251,191,36,.3)`},
	{".v2-info", `background:rgba(14,165,233,.14);border-color:rgba(56,189,248,.3);color:#bae6fd`},
	{".form-grid label,.form-grid-3 label", `color:#cbd5e1`},
	{".form-grid input,.form-grid-3 input,.form-grid select,.form-grid textarea", `background:#0f172a;border-color:var(--line-strong);color:var(--ink)`},
	{"p.ok", `background:rgba(16,185,129,.15);border-color:rgba(52,211,153,.3);color:#6ee7b7`},
	{".ro-box", `background:#0f172a;border-color:var(--line)`},
	{".combo-list", `background:var(--surface-2);border-color:var(--line-strong)`},
	{".combo-item:hover,.combo-item.active", `background:var(--accent-soft);color:var(--accent-ink)`},
})

var ssoAdminDarkCSS = buildDarkCSS([][2]string{
	{"body", `background:var(--v2-bg);color:var(--v2-ink)`},
	{".v2-sidebar", `background:var(--v2-surface);color:var(--v2-muted);border-right-color:var(--v2-line)`},
	{".v2-brand", `border-bottom-color:var(--v2-line)`},
	{".v2-brand img,.app-logo", `background:#1e293b;border-color:var(--line-strong)`},
	{".v2-nav-label", `color:#64748b`},
	{".v2-nav-item", `color:#cbd5e1`},
	{".v2-nav-item:hover", `background:#1e293b;color:var(--v2-ink)`},
	{".v2-nav-item:hover .v2-nav-icon", `color:#e2e8f0`},
	{".v2-nav-item.active", `background:rgba(14,165,233,.14);border-color:rgba(56,189,248,.3);color:#38bdf8`},
	{".v2-nav-item.active .v2-nav-icon", `color:#38bdf8`},
	{".v2-nav-badge", `background:#1e293b;color:#cbd5e1`},
	{".v2-nav-item.active .v2-nav-badge", `background:rgba(14,165,233,.22);color:#38bdf8`},
	{".v2-sidebar-footer", `border-top-color:var(--v2-line)`},
	{".v2-admin-box", `background:#0f172a;border-color:var(--v2-line)`},
	{".v2-admin-avatar", `background:rgba(14,165,233,.18);color:#38bdf8;border-color:rgba(56,189,248,.3)`},
	{".v2-back-btn", `background:var(--surface-2);border-color:var(--line-strong);color:var(--v2-ink)`},
	{".v2-back-btn:hover", `background:#293548;border-color:#475569`},
	{".v2-env-pill", `border-color:rgba(52,211,153,.3)`},
	{".button.secondary", `background:var(--surface-2);color:var(--v2-ink);border-color:var(--line-strong)`},
	{".button.secondary:hover", `background:#293548`},
	{".button.btn-danger", `background:var(--surface-2);color:var(--v2-danger);border-color:rgba(248,113,113,.35)`},
	{".button.btn-danger:hover", `background:var(--v2-danger-bg)`},
	{".alert.ok", `background:var(--v2-ok-bg);border-color:rgba(52,211,153,.3);color:#6ee7b7`},
	{".alert.err", `background:var(--v2-danger-bg);border-color:rgba(248,113,113,.3);color:#fca5a5`},
	{".kpi-val.ok", `background:transparent;color:var(--v2-ok)`},
	{".kpi-val.warn", `background:transparent;color:var(--v2-warn)`},
	{".kpi-val.danger", `background:transparent;color:var(--v2-danger)`},
	{".app-card:hover", `border-color:var(--line-strong)`},
	{".tag", `background:#1e293b;color:#cbd5e1;border-color:var(--line-strong)`},
	{".tag.ok", `border-color:rgba(52,211,153,.3)`},
	{".tag.warn", `border-color:rgba(251,191,36,.3)`},
	{".tag.danger", `border-color:rgba(248,113,113,.3)`},
	{".tag.info", `background:rgba(14,165,233,.15);color:#38bdf8;border-color:rgba(56,189,248,.3)`},
	{".code-chip", `background:#0f172a;border-color:var(--line-strong);color:#cbd5e1`},
	{".toolbar", `background:var(--v2-surface);border-bottom-color:var(--v2-line)`},
	{".search-bar input,.search-bar select,.bulk-bar select,.inline-form select", `background:#0f172a;border-color:var(--line-strong);color:var(--v2-ink)`},
	{".bulk-bar", `background:rgba(14,165,233,.12);border-bottom-color:rgba(56,189,248,.28)`},
	{"th", `background:#0f172a;border-bottom-color:var(--v2-line)`},
	{"td", `border-bottom-color:var(--v2-line)`},
	{"tr:hover td", `background:rgba(30,41,59,.55)`},
	{".dir-head", `background:#0f172a;border-bottom-color:var(--v2-line)`},
	{".dir-row", `border-bottom-color:var(--v2-line)`},
	{".dir-row:hover", `background:rgba(30,41,59,.55)`},
	{".dir-avatar", `background:rgba(14,165,233,.16);color:#38bdf8;border-color:rgba(56,189,248,.3)`},
	{".dir-avatar.ok", `background:var(--v2-ok-bg);color:var(--v2-ok);border-color:rgba(52,211,153,.3)`},
	{".dir-avatar.warn", `background:var(--v2-warn-bg);color:var(--v2-warn);border-color:rgba(251,191,36,.3)`},
	{".seg", `background:#0f172a;border-color:var(--line-strong)`},
	{".seg button.active", `background:#1e293b;color:var(--v2-ink)`},
	{".pill.approved", `background:var(--v2-ok-bg);color:#34d399`},
	{".pill.pending", `background:var(--v2-warn-bg);color:#fbbf24`},
	{".pill.rejected,.pill.disabled", `background:var(--v2-danger-bg);color:#f87171`},
	{".pill.admin", `background:rgba(14,165,233,.18);color:#38bdf8`},
	{".mem-row,.role-tap-card,.dash-row,.doc-step", `background:#0f172a;border-color:var(--line-strong)`},
	{".role-tap-seg", `background:#1e293b`},
	{".role-tap-seg button", `color:#94a3b8`},
	{".role-tap-seg button.active-off", `background:#111827;color:var(--v2-danger)`},
	{".role-tap-seg button.active-user", `background:#111827;color:var(--v2-ok)`},
	{".sso-modal", `background:var(--v2-surface);border-color:var(--line-strong);color:var(--v2-ink)`},
	{".modal-head", `background:#0f172a;border-bottom-color:var(--v2-line)`},
	{".modal-close", `background:var(--surface-2);border-color:var(--line-strong);color:var(--v2-muted)`},
	{".modal-close:hover", `background:#293548;color:var(--v2-ink)`},
	{".bar-track", `background:#1e293b`},
	{".doc-step code", `background:#1e293b;color:#e2e8f0`},
	{".code-pre", `border:1px solid var(--line-strong)`},
	{".combo-item:hover,.combo-item.active", `background:var(--v2-teal-soft);color:#38bdf8`},
})

func buildDarkCSS(rules [][2]string) string {
	var manual, media strings.Builder
	media.WriteString(`@media(prefers-color-scheme:dark){`)
	for _, r := range rules {
		sel, decl := r[0], r[1]
		manual.WriteString(prefixSelector("html[data-theme=\"dark\"]", sel))
		manual.WriteByte('{')
		manual.WriteString(decl)
		manual.WriteByte('}')

		media.WriteString(prefixSelector("html:not([data-theme=\"light\"])", sel))
		media.WriteByte('{')
		media.WriteString(decl)
		media.WriteByte('}')
	}
	media.WriteByte('}')
	return manual.String() + media.String()
}

func prefixSelector(prefix, sel string) string {
	parts := strings.Split(sel, ",")
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if p == ":root" {
			parts[i] = prefix
		} else {
			parts[i] = prefix + " " + p
		}
	}
	return strings.Join(parts, ",")
}
