FROM node:22-alpine

ENV NODE_ENV=production \
    TMPDIR=/tmp
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --chown=node:node src ./src

USER node
EXPOSE 7001
CMD ["node", "src/server.js"]
