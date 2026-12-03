FROM node:22-slim
ENV NODE_ENV=production DB_PATH=/data/garmin-sync.db
WORKDIR /app
COPY package.json server.mjs ./
# Runs as root: Render mounts the persistent disk at /data owned by root, so a non-root user cannot open the database there.
CMD ["node", "--no-warnings", "server.mjs"]
