FROM node:20-bookworm-slim

WORKDIR /app

COPY package*.json ./
RUN npm install --omit=dev

COPY . .

RUN mkdir -p /app/data /app/public && \
    cp /app/index.html /app/styles.css /app/app.js /app/admin.html /app/admin.js /app/account.html /app/account.js /app/public/

ENV NODE_ENV=production
EXPOSE 8080

CMD ["npm","start"]
