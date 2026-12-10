FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /app

COPY --chown=node:node sandbox-manager/package.json ./package.json
COPY --chown=node:node sandbox-manager/server.js ./server.js
COPY --chown=node:node sandbox-manager/service.js ./service.js
COPY --chown=node:node sandbox-manager/policy.js ./policy.js
COPY --chown=node:node sandbox-manager/registry.js ./registry.js
COPY --chown=node:node sandbox-manager/docker-engine.js ./docker-engine.js
COPY --chown=node:node sandbox-manager/test/docker-smoke.test.js ./test/docker-smoke.test.js
COPY --chown=node:node sandbox-manager/test/helpers.js ./test/helpers.js

USER node
EXPOSE 7003
CMD ["node", "server.js"]
