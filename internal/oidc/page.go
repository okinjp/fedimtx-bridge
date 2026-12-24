package oidc

// Shared look of the browser pages: plain, no decoration, following
// the reader's light/dark preference so the page is not a white glare
// at night. One definition for the login, notice and account pages.
const pageCSS = `
:root{color-scheme:light dark;--bg:#fdfdfc;--fg:#1c1e21;--muted:#5a5f66;--err:#b00020;--notice:#17603a;--link:#0b57d0;--input-bg:#fff;--border:#b9bec6;--button-bg:#eceef1}
@media (prefers-color-scheme:dark){:root{--bg:#17191c;--fg:#e6e8ea;--muted:#a7adb5;--err:#ff9d9d;--notice:#8fd6ab;--link:#9db8ff;--input-bg:#22252a;--border:#4a5058;--button-bg:#2a2e34}}
body{background:var(--bg);color:var(--fg);font-family:system-ui,sans-serif;margin:3rem auto;padding:0 1rem;line-height:1.6}
input{background:var(--input-bg);color:var(--fg);border:1px solid var(--border);border-radius:.3rem}
button{background:var(--button-bg);color:var(--fg);border:1px solid var(--border);border-radius:.3rem;cursor:pointer}
a{color:var(--link)}
[hidden]{display:none!important}
.err{color:var(--err)}.notice{color:var(--notice)}
small{color:var(--muted)}
.muted{color:var(--muted)}
h2.sub{font-size:.85rem;color:var(--muted);font-weight:normal;margin:1.4rem 0 .3rem}
.hrow{display:flex;align-items:stretch;gap:.4rem;margin:.25rem 0}
.hform{flex:1;display:flex}
.hbtn{flex:1;padding:.38rem .7rem;font-size:.95rem;text-align:left}
.hdel{padding:.38rem .6rem;font-size:.95rem;background:none;border:none;color:var(--muted)}
.more{display:block;padding:.3rem .7rem;background:none;border:none;color:var(--link);font-size:.9rem;text-align:left;cursor:pointer}
footer{margin-top:2.5rem}
`

// footerTmpl is the operator link shown at the foot of every page when
// [server] operator_url is configured; nothing when it is not.
const footerTmpl = `{{if .OperatorURL}}<footer><p><small><a href="{{.OperatorURL}}" rel="noreferrer">運用者情報</a></small></p></footer>{{end}}`
