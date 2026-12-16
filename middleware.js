// Password gate for the whole site (Vercel Routing Middleware, no build step).
// Guests enter the password once; a cookie keeps them in for 60 days.
// To change the password: put the SHA-256 of "sh-2027:<new password>" in HASH.

export const config = {
  // fonts and the grain texture stay public so the password page can use them
  matcher: ['/((?!fonts/|img/grain\\.png|favicon\\.ico).*)'],
};

const HASH = '61679e23c5565f46cd1624f3065627b9c1da0e22d3c7e1c5a0e790c709b84b87';
const COOKIE = 'sh_gate';
const MAX_AGE = 60 * 60 * 24 * 60;

async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hasCookie(request) {
  const raw = request.headers.get('cookie') || '';
  return raw.split(/;\s*/).some((c) => c === `${COOKIE}=${HASH}`);
}

function safeNext(value) {
  const v = typeof value === 'string' ? value : '/';
  return v.startsWith('/') && !v.startsWith('//') ? v : '/';
}

export default async function middleware(request) {
  if (hasCookie(request)) return; // let the request through

  const url = new URL(request.url);

  if (request.method === 'POST' && url.pathname === '/__unlock') {
    const form = await request.formData();
    const pw = String(form.get('password') || '').trim().toLowerCase();
    const next = safeNext(String(form.get('next') || '/'));
    if ((await sha256(`sh-2027:${pw}`)) === HASH) {
      return new Response(null, {
        status: 303,
        headers: {
          Location: next,
          'Set-Cookie': `${COOKIE}=${HASH}; Path=/; Max-Age=${MAX_AGE}; HttpOnly; Secure; SameSite=Lax`,
          'Cache-Control': 'no-store',
        },
      });
    }
    return gate(next, true);
  }

  return gate(url.pathname + url.search, false);
}

function gate(next, wrong) {
  const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Sophie &amp; Harrison</title>
<style>
@font-face{font-family:"Nocturne";src:url(/fonts/LeStudioNocturne.woff2) format("woff2");font-display:swap}
@font-face{font-family:"Baroon";src:url(/fonts/Baroon.woff2) format("woff2");font-display:swap}
@font-face{font-family:"Cormorant";src:url(/fonts/cormorant-400.woff2) format("woff2");font-display:swap}
*{box-sizing:border-box;margin:0}
html,body{height:100%}
body{background:#131916;color:#F4EEE3;font-family:"Cormorant",Georgia,serif;display:grid;place-items:center;padding:24px;-webkit-font-smoothing:antialiased}
body::after{content:"";position:fixed;inset:0;pointer-events:none;background:url(/img/grain.png) 0 0/256px 256px;opacity:.07}
main{width:100%;max-width:420px;text-align:center}
h1{font-family:"Nocturne",cursive;font-weight:400;font-size:clamp(2.8rem,9vw,4.2rem);line-height:1.7;letter-spacing:.01em}
h1 span{display:block}
.date{font-family:"Baroon",sans-serif;font-size:.72rem;letter-spacing:.32em;text-transform:uppercase;color:rgba(244,238,227,.7);margin-top:1.1rem}
form{margin:3.2rem auto 0;display:grid;gap:12px;justify-items:center;max-width:280px}
label{font-family:"Baroon",sans-serif;font-size:.66rem;letter-spacing:.34em;text-transform:uppercase;color:rgba(244,238,227,.62)}
input{width:100%;background:transparent;border:0;border-bottom:1px solid rgba(244,238,227,.28);border-radius:0;color:#F4EEE3;font:inherit;font-size:1.5rem;letter-spacing:.35em;text-align:center;padding:.35rem 0 .55rem;outline:none;transition:border-color .5s ease;-webkit-appearance:none;appearance:none}
input:focus{border-bottom-color:#C9A86A}
input[aria-invalid="true"]{border-bottom-color:#E7B9B3}
button{margin-top:18px;background:transparent;color:#F4EEE3;border:1px solid rgba(244,238,227,.42);border-radius:999px;font-family:"Baroon",sans-serif;font-size:.68rem;letter-spacing:.34em;text-indent:.34em;text-transform:uppercase;padding:14px 40px 13px;cursor:pointer;min-height:44px;transition:background .4s ease,color .4s ease,border-color .4s ease}
button:hover{background:#F4EEE3;color:#131916;border-color:#F4EEE3}
button:focus-visible{outline:1px solid #C9A86A;outline-offset:5px}
.err{font-size:1.05rem;font-style:italic;color:#E7B9B3;min-height:1.3em}
</style>
</head>
<body>
<main>
  <h1><span>Sophie &amp;</span><span>Harrison</span></h1>
  <p class="date">October 8 – 10, 2027</p>
  <form method="post" action="/__unlock">
    <label for="pw">Password</label>
    <input id="pw" name="password" type="password" autocomplete="current-password" autocapitalize="none" spellcheck="false" required autofocus${wrong ? ' aria-describedby="err" aria-invalid="true"' : ''}>
    <input type="hidden" name="next" value="${esc(next)}">
    <p class="err" id="err" role="alert">${wrong ? 'That password didn’t work. Try again.' : ''}</p>
    <button type="submit">Enter</button>
  </form>
</main>
</body>
</html>`;
  return new Response(html, {
    status: wrong ? 401 : 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow' },
  });
}
