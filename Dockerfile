# kuma-probe-flux: the Uptime Kuma probe and its helper (one image, ROLE=helper | probe).
ARG BASE_IMAGE=node:24-alpine
FROM ${BASE_IMAGE}

ARG FLUX_IMAGE_VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="kuma-probe-flux" \
      org.opencontainers.image.description="Probes in other countries for Uptime Kuma on Flux, and the helper that registers them" \
      org.opencontainers.image.source="https://github.com/RunOnFlux/kuma-probe-flux" \
      org.opencontainers.image.version="${FLUX_IMAGE_VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT"
ENV FLUX_IMAGE_VERSION=${FLUX_IMAGE_VERSION} NODE_ENV=production

WORKDIR /probe
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY src ./src
USER node
EXPOSE 8080
CMD ["node", "src/index.js"]
