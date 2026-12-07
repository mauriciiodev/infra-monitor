FROM node:22-alpine
RUN apk add --no-cache iputils
WORKDIR /app
COPY server.mjs monitor.mjs ./
COPY public ./public
USER node
CMD ["node","server.mjs"]
