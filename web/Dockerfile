FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
RUN addgroup -S wardknox && adduser -S wardknox -G wardknox
COPY --from=builder --chown=wardknox:wardknox /app/.next/standalone ./
COPY --from=builder --chown=wardknox:wardknox /app/.next/static ./.next/static
USER wardknox
EXPOSE 3000
CMD ["node", "server.js"]
