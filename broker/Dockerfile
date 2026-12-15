FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /broker .

FROM scratch
COPY --from=build /broker /broker
USER 65534
EXPOSE 8081
ENTRYPOINT ["/broker"]
