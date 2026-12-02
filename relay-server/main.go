package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/devlup-labs/Ghostwire/relay-server/server"
)

type heartbeat struct {
	RelayID  string `json:"relayId"`
	Endpoint string `json:"endpoint"`
	Sessions int    `json:"sessions"`
}

func main() {
	generateKey := flag.Bool("generate-signing-key", false, "print an Ed25519 relay-ticket public/private keypair")
	flag.Parse()
	if *generateKey {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("GHOSTWIRE_RELAY_SIGNING_KEY=%s\nGHOSTWIRE_RELAY_PUBLIC_KEY=%s\n", base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub))
		return
	}
	cfg := server.ConfigFromEnv()
	s, err := server.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serveErr := make(chan error, 1)
	go func() { serveErr <- s.Serve() }()
	coord := strings.TrimRight(os.Getenv("GHOSTWIRE_COORDINATION_URL"), "/")
	token := os.Getenv("GHOSTWIRE_RELAY_HEARTBEAT_TOKEN")
	endpoint := os.Getenv("GHOSTWIRE_RELAY_PUBLIC_ENDPOINT")
	if coord == "" || token == "" || endpoint == "" {
		log.Printf("relay heartbeat disabled: coordination URL, heartbeat token, or public endpoint is unset")
	} else {
		go heartbeatLoop(ctx, cfg.RelayID, endpoint, coord, token)
	}
	select {
	case err := <-serveErr:
		if err != nil {
			log.Fatal(err)
		}
	case <-ctx.Done():
		_ = s.Close()
		select {
		case <-serveErr:
		case <-time.After(5 * time.Second):
		}
		fmt.Println("relay stopped")
	}
}

func heartbeatLoop(ctx context.Context, relayID, endpoint, coord, token string) {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	send := func() {
		payload, _ := json.Marshal(heartbeat{RelayID: relayID, Endpoint: endpoint})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, coord+"/api/v1/relay/heartbeat", bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("relay heartbeat failed: %v", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			log.Printf("coordination rejected relay heartbeat: status=%d", resp.StatusCode)
		}
	}
	send()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			send()
		}
	}
}
