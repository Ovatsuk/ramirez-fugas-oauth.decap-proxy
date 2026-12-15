
import { OAuthClient } from './oauth';

interface Env {
  GITHUB_OAUTH_ID: string;
  GITHUB_OAUTH_SECRET: string;
  GITHUB_REPO_PRIVATE?: string;
}

function randomHex(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);

  return Array.from(buf)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function getRedirectUri(url: URL): string {
  return `${url.origin}/callback?provider=github`;
}

function getCookie(request: Request, name: string): string | undefined {
  const cookies = request.headers.get('Cookie') || '';

  const cookie = cookies
    .split(';')
    .map((item) => item.trim())
    .find((item) => item.startsWith(`${name}=`));

  return cookie?.slice(name.length + 1);
}

function stateCookie(state: string, url: URL): string {
  const secure = url.protocol === 'https:' ? '; Secure' : '';

  return `oauth_state=${state}; HttpOnly; SameSite=Lax; Path=/; Max-Age=600${secure}`;
}

function clearStateCookie(url: URL): string {
  const secure = url.protocol === 'https:' ? '; Secure' : '';

  return `oauth_state=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`;
}

const createOAuth = (env: Env) => {
  if (!env.GITHUB_OAUTH_ID || !env.GITHUB_OAUTH_SECRET) {
    throw new Error('GitHub OAuth credentials are missing');
  }

  return new OAuthClient({
    id: env.GITHUB_OAUTH_ID,
    secret: env.GITHUB_OAUTH_SECRET,
    target: {
      tokenHost: 'https://github.com',
      tokenPath: '/login/oauth/access_token',
      authorizePath: '/login/oauth/authorize',
    },
  });
};

const handleAuth = async (url: URL, env: Env) => {
  if (url.searchParams.get('provider') !== 'github') {
    return new Response('Invalid provider', { status: 400 });
  }

  const repoIsPrivate =
    env.GITHUB_REPO_PRIVATE !== undefined &&
    env.GITHUB_REPO_PRIVATE !== '0';

  const repoScope = repoIsPrivate
    ? 'repo,user'
    : 'public_repo,user';

  const state = randomHex(32);
  const oauth = createOAuth(env);

  const authorizationUri = oauth.authorizeURL({
    redirect_uri: getRedirectUri(url),
    scope: repoScope,
    state,
  });

  return new Response(null, {
    status: 302,
    headers: {
      Location: authorizationUri,
      'Set-Cookie': stateCookie(state, url),
      'Cache-Control': 'no-store',
    },
  });
};

const callbackScriptResponse = (token: unknown) => {
  const payload = JSON.stringify({ token });

  return new Response(
    `<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <title>Decap Authorization</title>
</head>
<body>
  <p>Authorizing Decap...</p>

  <script>
    (function () {
      if (!window.opener) {
        document.body.textContent =
          'Authorization completed, but no CMS window was found. You can close this window.';
        return;
      }

      const payload = ${JSON.stringify(payload)};

      const receiveMessage = function () {
        window.opener.postMessage(
          'authorization:github:success:' + payload,
          '*'
        );

        window.removeEventListener('message', receiveMessage, false);
        window.close();
      };

      window.addEventListener('message', receiveMessage, false);

      window.opener.postMessage('authorizing:github', '*');
    })();
  </script>
</body>
</html>`,
    {
      headers: {
        'Content-Type': 'text/html; charset=UTF-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      },
    }
  );
};

const handleCallback = async (
  request: Request,
  url: URL,
  env: Env
) => {
  if (url.searchParams.get('provider') !== 'github') {
    return new Response('Invalid provider', { status: 400 });
  }

  const code = url.searchParams.get('code');
  const returnedState = url.searchParams.get('state');
  const savedState = getCookie(request, 'oauth_state');

  if (!code) {
    return new Response('Missing code', { status: 400 });
  }

  if (
    !returnedState ||
    !savedState ||
    returnedState !== savedState
  ) {
    return new Response('Invalid OAuth state', { status: 403 });
  }

  const oauth = createOAuth(env);

  const token = await oauth.getToken({
    code,
    redirect_uri: getRedirectUri(url),
  });

  const response = callbackScriptResponse(token);

  response.headers.set('Set-Cookie', clearStateCookie(url));

  return response;
};

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext
  ): Promise<Response> {
    const url = new URL(request.url);

    console.log(`Request: ${url.pathname}`);

    try {
      if (url.pathname === '/auth') {
        return await handleAuth(url, env);
      }

      if (url.pathname === '/callback') {
        return await handleCallback(request, url, env);
      }

      return new Response('Hello 👋', {
        headers: {
          'Content-Type': 'text/plain',
        },
      });
    } catch (error) {
      console.error('OAuth error:', error);

      return new Response('OAuth authentication failed', {
        status: 500,
      });
    }
  },
};
