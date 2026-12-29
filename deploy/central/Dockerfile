# Stage 1: Build Central Web UI (Node 22)
FROM node:22-bookworm-slim AS ui-build
WORKDIR /src/web/central

COPY web/central/package.json web/central/package-lock.json ./
RUN npm ci --ignore-scripts

COPY web/central/ ./
RUN npm run build

# Stage 2: Build DiagSpan.Central (.NET SDK 10.0.405)
FROM mcr.microsoft.com/dotnet/sdk:10.0.405 AS dotnet-build
WORKDIR /src

COPY Directory.Build.props global.json DiagSpan.Central.slnx ./
COPY src/DiagSpan.Core/DiagSpan.Core.csproj src/DiagSpan.Core/
COPY src/DiagSpan.Central/DiagSpan.Central.csproj src/DiagSpan.Central/
RUN dotnet restore src/DiagSpan.Central/DiagSpan.Central.csproj

COPY src/DiagSpan.Core/ src/DiagSpan.Core/
COPY src/DiagSpan.Central/ src/DiagSpan.Central/
COPY --from=ui-build /src/web/central/dist/ src/DiagSpan.Central/wwwroot/

RUN dotnet publish src/DiagSpan.Central/DiagSpan.Central.csproj \
    -c Release \
    --no-restore \
    -o /app/publish

# Stage 3: Minimal Linux runtime (.NET ASP.NET Core 10.0.16)
FROM mcr.microsoft.com/dotnet/aspnet:10.0.16 AS runtime

# OpenLDAP runtime library (libldap2) and CA bundle required for native Linux LDAPS verification
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libldap2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=dotnet-build /app/publish ./

RUN mkdir -p /var/lib/diagspan-central/keys /var/lib/diagspan-central/certs \
    && chown -R app:app /var/lib/diagspan-central

ENV ASPNETCORE_URLS=http://+:8080
ENV ASPNETCORE_ENVIRONMENT=Production
ENV DOTNET_EnableDiagnostics=0
ENV LDAPTLS_REQCERT=demand
ENV Central__Storage__DataProtectionKeysPath=/var/lib/diagspan-central/keys

USER app
EXPOSE 8080
EXPOSE 8443

ENTRYPOINT ["dotnet", "DiagSpan.Central.dll"]
