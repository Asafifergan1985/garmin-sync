FROM node:22-slim
ENV NODE_ENV=production DB_PATH=/data/garmin-sync.db
WORKDIR /app
COPY package.json server.mjs ./
RUN mkdir -p /data && chown node:node /data
USER node
CMD ["node", "--no-warnings", "server.mjs"]
