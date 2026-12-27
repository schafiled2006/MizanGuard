FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY src/Shared/MizanGuard.Observability/ src/Shared/MizanGuard.Observability/
COPY src/Services/Audit/ src/Services/Audit/
RUN dotnet publish src/Services/Audit/Audit.API/Audit.API.csproj -c Release -o /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:8.0
WORKDIR /app
COPY --from=build /app/publish .
ENV ASPNETCORE_URLS=http://+:5103
EXPOSE 5103
ENTRYPOINT ["dotnet", "Audit.API.dll"]
