# syntax=docker/dockerfile:1.7

# ─── deps ────────────────────────────────────────────────────
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

# ─── build ───────────────────────────────────────────────────
FROM node:22-alpine AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npx prisma generate
RUN npm run build

# ─── runtime ─────────────────────────────────────────────────
FROM node:22-alpine AS runtime
ENV NODE_ENV=production
WORKDIR /app
RUN addgroup -g 1001 -S nodejs && adduser -S nestjs -u 1001

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# The image entrypoint runs `prisma migrate deploy`, so the Prisma CLI
# must exist in the runtime image even though it's a devDependency.
# Install it standalone (no-save) at the version pinned in
# package.json — this keeps the two in sync automatically. Dropping
# --omit=dev above instead would ship the entire dev toolchain
# (jest, eslint, ts-jest…) in the production image.
RUN npm install --no-save --no-audit --no-fund \
      "prisma@$(node -p "require('./package.json').devDependencies.prisma")"

COPY --from=build /app/dist ./dist
COPY --from=build /app/prisma ./prisma
COPY --from=build /app/node_modules/.prisma ./node_modules/.prisma
COPY --from=build /app/node_modules/@prisma ./node_modules/@prisma

COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# Nothing installs packages at runtime, and the npm bundled with the base
# image ships its own dependency tree (e.g. a vulnerable cross-spawn) that
# the image scan flags. Remove the package-manager toolchain.
RUN rm -rf /usr/local/lib/node_modules/npm \
           /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm \
           /usr/local/bin/npx \
           /usr/local/bin/corepack

USER nestjs
EXPOSE 3000

# Entrypoint applies migrations, then exec's this CMD — so Node receives
# SIGTERM directly and the shutdown hooks in src/main.ts can run.
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["node", "dist/main.js"]