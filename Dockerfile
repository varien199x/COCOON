FROM node:22-alpine AS builder
WORKDIR /src

COPY server/package*.json server/
RUN npm --prefix server ci
COPY server server
RUN npm --prefix server run build

COPY app/package*.json app/
RUN npm --prefix app ci
COPY app app
RUN npm --prefix app run build

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8787
ENV HOST=0.0.0.0
ENV STATIC_DIR=/app/public

COPY server/package*.json ./
RUN npm ci --omit=dev
COPY --from=builder /src/server/dist ./dist
COPY --from=builder /src/app/dist ./public

EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8787/health || exit 1
CMD ["node", "dist/relay.js"]
