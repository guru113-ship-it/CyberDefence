FROM node:20-alpine

WORKDIR /app

# Install deps first
COPY package*.json ./
RUN npm ci --omit=dev

# Copy source
COPY . .

EXPOSE 4000

CMD ["node", "server.js"]
