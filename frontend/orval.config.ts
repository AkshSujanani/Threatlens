import { defineConfig } from 'orval'

/**
 * Generates src/api/generated/ from the committed contract. Never edit that folder by hand:
 * change the backend schema, export shared/openapi.json, then run `npm run api:gen`.
 */
export default defineConfig({
  threatlens: {
    input: '../shared/openapi.json',
    output: {
      mode: 'tags-split',
      target: 'src/api/generated',
      schemas: 'src/api/generated/model',
      client: 'react-query',
      httpClient: 'fetch',
      mock: true,
      clean: true,
      override: {
        mutator: { path: 'src/api/http.ts', name: 'http' },
        // Hooks return the body itself. Error responses are thrown as ApiError.
        fetch: { includeHttpResponseReturnType: false },
      },
    },
  },
})
