# Full Debian image: includes python3 (for the AST analyzer) and build tools (for better-sqlite3)
FROM node:22-bookworm

WORKDIR /app

COPY package.json bun.lock ./
# tsx is a devDependency and is needed at runtime, so install everything
RUN npm install

COPY . .
RUN npm run build

ENV NODE_ENV=production
ENV GHOSTSPEC_DB_PATH=/app/data/ghostspec.db

EXPOSE 3000
CMD ["npm", "start"]
