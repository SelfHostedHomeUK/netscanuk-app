FROM node:24-alpine
RUN apk add --no-cache nmap nmap-scripts
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
EXPOSE 3004
CMD ["node", "server.js"]
