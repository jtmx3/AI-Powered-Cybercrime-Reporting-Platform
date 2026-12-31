# ==============================================================================
# WATHIQ / ACCP — Hardened Multi-Stage .NET 10 Dockerfile (Non-Root Runtime)
# ==============================================================================
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY ACCP.Domain/ACCP.Domain.csproj ACCP.Domain/
COPY ACCP.Application/ACCP.Application.csproj ACCP.Application/
COPY ACCP.Infrastructure/ACCP.Infrastructure.csproj ACCP.Infrastructure/
COPY ACCP.Web/ACCP.Web.csproj ACCP.Web/

RUN dotnet restore ACCP.Web/ACCP.Web.csproj

COPY ACCP.Domain/ ACCP.Domain/
COPY ACCP.Application/ ACCP.Application/
COPY ACCP.Infrastructure/ ACCP.Infrastructure/
COPY ACCP.Web/ ACCP.Web/

RUN dotnet publish ACCP.Web/ACCP.Web.csproj \
    -c Release \
    -o /app/publish \
    --no-restore \
    /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app

# Create isolated persistent App_Data directories owned by the non-root 'app' user.
RUN mkdir -p /app/App_Data/Evidence /app/App_Data/DataProtectionKeys /app/App_Data/Models \
    && chown -R app:app /app

COPY --from=build --chown=app:app /app/publish .

ENV ASPNETCORE_URLS=http://+:8080 \
    DOTNET_EnableDiagnostics=0

USER app
EXPOSE 8080

ENTRYPOINT ["dotnet", "ACCP.Web.dll"]
