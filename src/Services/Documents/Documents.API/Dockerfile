FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY src/Shared/MizanGuard.Observability/ src/Shared/MizanGuard.Observability/
COPY src/Services/Documents/ src/Services/Documents/
RUN dotnet publish src/Services/Documents/Documents.API/Documents.API.csproj -c Release -o /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:8.0
WORKDIR /app
COPY --from=build /app/publish .
COPY eval/datasets/persian_corpus /app/eval/datasets/persian_corpus
ENV ASPNETCORE_URLS=http://+:5102
ENV CorpusDir=/app/eval/datasets/persian_corpus
EXPOSE 5102
ENTRYPOINT ["dotnet", "Documents.API.dll"]
