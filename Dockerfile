ARG NODE_BASE_IMAGE=node:22.24.0-alpine3.24@sha256:c61d3350ca158f233d0089b94230c2225bbad04cf25d7c7b9f7dd1a113ff8a75

FROM ${NODE_BASE_IMAGE} AS deps
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

# Continue from the installed dependencies: copying node_modules between stages
# takes minutes on a busy CI host.
FROM deps AS build

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1

COPY Dockerfile package.json package-lock.json next.config.ts proxy.ts tsconfig.json next-env.d.ts ./
COPY app ./app
COPY lib ./lib
COPY public ./public

# A fingerprint of the sources in this image. CI recomputes it from the
# checkout, because a runner may silently reuse an image from an older commit.
# Tests are left out here too: .dockerignore does not apply to a build from a tar.
RUN find Dockerfile package.json package-lock.json next.config.ts proxy.ts app lib public -type f ! -name '*.test.ts' \
  | LC_ALL=C sort | xargs sha256sum | sha256sum > source.sha256

RUN npm run build

FROM ${NODE_BASE_IMAGE} AS runner
WORKDIR /app

ARG BUILD_VERSION=local
ARG BUILD_REVISION=local

ENV NODE_ENV=production
ENV HOSTNAME=0.0.0.0
ENV PORT=3000
ENV NEXT_TELEMETRY_DISABLED=1
ENV CERTSCOPE_BUILD_REVISION=$BUILD_REVISION

LABEL org.opencontainers.image.revision=$BUILD_REVISION \
  org.opencontainers.image.version=$BUILD_VERSION \
  org.opencontainers.image.title="CertScope" \
  org.opencontainers.image.licenses="MIT" \
  org.opencontainers.image.description="Explainable DNS, TLS and HTTP posture inspection with hardened SSRF boundaries."

RUN addgroup --system --gid 1001 nodejs \
  && adduser --system --uid 1001 nextjs

# The runtime does not need package managers. Upgrade the pinned Alpine layer
# to the current security revision, then remove npm/npx/corepack from the
# attack surface scanned and shipped with production.
RUN apk upgrade --no-cache \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
  && rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack

COPY --from=build --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=build --chown=nextjs:nodejs /app/.next/static ./.next/static
COPY --from=build --chown=nextjs:nodejs /app/public ./public
COPY --from=build --chown=nextjs:nodejs /app/source.sha256 ./source.sha256

USER nextjs

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -q -O /dev/null --timeout=4 http://127.0.0.1:3000/api/health || exit 1

CMD ["node", "server.js"]
