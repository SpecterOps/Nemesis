########################
# Restore (cached until the project file changes)
########################
FROM mcr.microsoft.com/dotnet/sdk:11.0@sha256:df45bb838cf806ad4436aac1bf2246187824dd6b87c7c6d08b35238a33a57112 AS restore
WORKDIR /src/projects/dotnet_service
COPY projects/dotnet_service/ILSpyDecompilerService.csproj projects/dotnet_service/global.json ./
# The packages stay in the layer: dev's dotnet run needs them
RUN dotnet restore ILSpyDecompilerService.csproj

########################
# Development (dotnet run)
########################
FROM restore AS dev
COPY projects/dotnet_service/ ./
EXPOSE 5000
ENTRYPOINT ["dotnet", "run", "--urls", "http://0.0.0.0:5000"]

########################
# Publish (builds once)
########################
FROM restore AS publish
COPY projects/dotnet_service/ ./
RUN dotnet publish ILSpyDecompilerService.csproj -c Release --no-restore -o /app/publish

########################
# Production
########################
FROM mcr.microsoft.com/dotnet/aspnet:11.0@sha256:529e320c926237e4e65460db697c580d8f83c0c573bb340e6846a7e8d46cb8bf AS prod
WORKDIR /app

# curl: the compose health check
RUN apt-get update && \
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -r appuser && useradd -r -g appuser appuser

COPY --from=publish --chown=appuser:appuser /app/publish .
USER appuser

EXPOSE 5000
ENTRYPOINT ["dotnet", "ILSpyDecompilerService.dll", "--urls", "http://0.0.0.0:5000"]
