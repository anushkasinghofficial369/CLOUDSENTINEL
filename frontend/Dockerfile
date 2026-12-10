FROM node:25-alpine AS deps
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

FROM node:25-alpine AS builder
WORKDIR /app/frontend
COPY --from=deps /app/frontend/node_modules ./node_modules
COPY frontend ./
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:25-alpine AS runner
WORKDIR /app/frontend
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0

RUN addgroup -g 10001 -S sentinel && adduser -S sentinel -u 10001 -G sentinel
COPY --from=builder --chown=sentinel:sentinel /app/frontend/.next ./.next
COPY --from=builder --chown=sentinel:sentinel /app/frontend/node_modules ./node_modules
COPY --from=builder --chown=sentinel:sentinel /app/frontend/package.json ./package.json
COPY --from=builder --chown=sentinel:sentinel /app/frontend/next.config.ts ./next.config.ts

USER sentinel
EXPOSE 3000

CMD ["npm", "run", "start"]
