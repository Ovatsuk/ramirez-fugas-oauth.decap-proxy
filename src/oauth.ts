
type OAuthConfig = {
  id: string;
  secret: string;
  target: {
    tokenHost: string;
    tokenPath: string;
    authorizePath: string;
  };
};

export class OAuthClient {
  private clientConfig: OAuthConfig;

  constructor(config: OAuthConfig) {
    this.clientConfig = config;
  }

  authorizeURL(options: {
    redirect_uri: string;
    scope: string;
    state: string;
  }): string {
    const { id, target } = this.clientConfig;
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: id,
      redirect_uri: options.redirect_uri,
      scope: options.scope,
      state: options.state,
    });

    return `${target.tokenHost}${target.authorizePath}?${params}`;
  }

  async getToken(options: {
    code: string;
    redirect_uri: string;
  }): Promise<string> {
    const { id, secret, target } = this.clientConfig;

    const response = await fetch(
      `${target.tokenHost}${target.tokenPath}`,
      {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          client_id: id,
          client_secret: secret,
          code: options.code,
          redirect_uri: options.redirect_uri,
          grant_type: 'authorization_code',
        }),
      }
    );

    const result = await response.json() as {
      access_token?: string;
      error?: string;
      error_description?: string;
    };

    if (!response.ok || !result.access_token) {
      throw new Error(
        result.error_description ||
        result.error ||
        'GitHub OAuth token exchange failed'
      );
    }

    return result.access_token;
  }
}
