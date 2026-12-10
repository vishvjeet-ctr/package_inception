FROM node:22-alpine@sha256:9b3daf9d7e9859e656fbee474011092d9235b866b0f845f6da7134b799d05518

ENV HOME=/tmp \
    TMPDIR=/tmp \
    npm_config_cache=/tmp/npm-cache \
    npm_config_offline=true
WORKDIR /tmp
USER 1000:1000
CMD ["node", "--version"]
