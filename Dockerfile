FROM node:22-alpine AS runtime
WORKDIR /app
COPY package.json LICENSE README.md server.json ./
COPY bin ./bin
COPY src ./src
COPY types ./types
COPY skills ./skills
RUN addgroup -S ops && adduser -S ops -G ops && chmod +x bin/ops-cage.mjs
USER ops
ENTRYPOINT ["node", "/app/bin/ops-cage.mjs"]
CMD ["--help"]
