import * as Sentry from '@sentry/react';

function stripUrlQuery(value: string): string {
  return value.split(/[?#]/, 1)[0] || value;
}

function redactClientText(value: string): string {
  return value.replace(/(Bearer|JWT|Token)[ ]+[^ \t\r\n]{12,}/gi, '$1 [REDACTED]');
}

function sanitizeRecord(record: Record<string, unknown>): void {
  const sensitiveKey = /authorization|cookie|password|secret|token|api[_-]?key|credential|payload|request.?body|response.?body/i;
  for (const key of Object.keys(record)) {
    if (sensitiveKey.test(key)) {
      delete record[key];
      continue;
    }
    const value = record[key];
    if (typeof value === 'string') {
      const sanitized = redactClientText(value);
      record[key] = /url|href/i.test(key) ? stripUrlQuery(sanitized) : sanitized;
    }
  }
}

const dsn = import.meta.env.VITE_SENTRY_DSN?.trim();

if (dsn) {
  Sentry.init({
    dsn,
    environment: import.meta.env.MODE,
    tracesSampleRate: import.meta.env.PROD ? 0.05 : 0.1,
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
      graphQL: { document: false, variables: false },
      genAI: { inputs: false, outputs: false },
      mcp: { inputs: false, outputs: false },
      databaseQueryData: false,
      queues: false,
      stackFrameVariables: false,
      frameContextLines: 0,
    } satisfies Sentry.ExhaustiveDataCollection,
    beforeSend(event) {
      if (event.user) delete event.user;
      if (event.request) {
        delete event.request.data;
        delete event.request.cookies;
        delete event.request.headers;
        if (typeof event.request.url === 'string') {
          event.request.url = stripUrlQuery(event.request.url);
        }
      }
      if (typeof event.transaction === 'string') {
        event.transaction = stripUrlQuery(event.transaction);
      }
      if (typeof event.message === 'string') {
        event.message = redactClientText(event.message);
      }
      if (typeof event.logentry?.message === 'string') {
        event.logentry.message = redactClientText(event.logentry.message);
      }
      for (const exception of event.exception?.values ?? []) {
        if (typeof exception.value === 'string') {
          exception.value = redactClientText(exception.value);
        }
      }
      if (event.extra) sanitizeRecord(event.extra);
      for (const breadcrumb of event.breadcrumbs ?? []) {
        if (typeof breadcrumb.message === 'string') {
          breadcrumb.message = redactClientText(breadcrumb.message);
        }
        if (breadcrumb.data) sanitizeRecord(breadcrumb.data);
      }
      return event;
    },
  });
}
