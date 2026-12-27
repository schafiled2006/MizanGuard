FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY src/Shared/MizanGuard.Observability/ src/Shared/MizanGuard.Observability/
COPY src/ApiGateways/YarpApiGateway/ src/ApiGateways/YarpApiGateway/
RUN dotnet publish src/ApiGateways/YarpApiGateway/YarpApiGateway.csproj -c Release -o /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:8.0
WORKDIR /app
COPY --from=build /app/publish .
ENV ASPNETCORE_URLS=http://+:5000
EXPOSE 5000
ENTRYPOINT ["dotnet", "YarpApiGateway.dll"]
