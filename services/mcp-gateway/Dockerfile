# Stage 1: Build TypeScript MCP Security Gateway bundle
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc \
    npm ci --no-audit --no-fund

COPY tsconfig.server.json ./
COPY src ./src
COPY services ./services
COPY policies ./policies
RUN npm run build:mcp-gateway

# Stage 2: Minimal production runtime (non-root)
FROM node:22-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=8080

COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc \
    npm ci --omit=dev --no-audit --no-fund && \
    npm cache clean --force

COPY --from=builder --chown=node:node /app/dist-mcp-gateway ./dist-mcp-gateway
COPY --from=builder --chown=node:node /app/policies/mcp_gateway.wasm ./policies/mcp_gateway.wasm

USER node
EXPOSE 8080

CMD ["node", "dist-mcp-gateway/index.mjs"]
