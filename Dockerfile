FROM node:22-slim
ENV NODE_ENV=production DB_PATH=/data/garmin-sync.db
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY server.mjs instrument.mjs backup.mjs ./
# Runs as root: Render mounts the persistent disk at /data owned by root, so a non-root user cannot open the database there.
# instrument.mjs loads first so Sentry (when SENTRY_DSN is set) can watch HTTP requests and catch errors.
CMD ["node", "--no-warnings", "--import", "./instrument.mjs", "server.mjs"]
