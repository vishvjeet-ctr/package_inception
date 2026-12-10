FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /app
COPY --chown=node:node src ./src
USER node
EXPOSE 3128
CMD ["node", "src/server.js"]
