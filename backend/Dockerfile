FROM node:22-bookworm-slim

ENV NODE_ENV=production
WORKDIR /app

COPY backend/functions/api/package.json ./package.json
RUN npm install --omit=dev --no-audit --no-fund

COPY backend/functions/api/ ./

EXPOSE 10000
CMD ["npm", "start"]
