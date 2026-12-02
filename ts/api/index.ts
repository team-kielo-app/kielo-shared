import { client } from './generated/client.gen';

export * from './generated';
export { client } from './generated/client.gen';

export interface KieloApiConfig {
  baseUrl: string;
  credentials?: RequestCredentials;
  getAuthToken?: () => string | null | undefined | Promise<string | null | undefined>;
  headers?: Record<string, string>;
}

let authInterceptor: ((request: Request) => Promise<Request>) | null = null;

export function configureKieloApi(config: KieloApiConfig): void {
  client.setConfig({
    baseUrl: config.baseUrl,
    ...(config.credentials ? { credentials: config.credentials } : {}),
    ...(config.headers ? { headers: config.headers } : {}),
  });
  if (authInterceptor) {
    client.interceptors.request.eject(authInterceptor);
    authInterceptor = null;
  }
  const getAuthToken = config.getAuthToken;
  if (getAuthToken) {
    authInterceptor = async (request: Request) => {
      const token = await getAuthToken();
      if (token) request.headers.set('Authorization', `Bearer ${token}`);
      return request;
    };
    client.interceptors.request.use(authInterceptor);
  }
}
