// Example: login, Hindi search, insert, realtime — against a
// local GharBase. Fake credentials; set real ones via env.
//
//	GHARBASE_URL=http://127.0.0.1:8765 \
//	GHARBASE_EMAIL=ram@example.com GHARBASE_PASSWORD=... \
//	go run ./examples
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	gharbase "gharbase/sdk/go"
)

func main() {
	ctx := context.Background()
	gb, err := gharbase.NewClient(envOr("GHARBASE_URL", "http://127.0.0.1:8765"))
	if err != nil {
		log.Fatal(err)
	}
	user, err := gb.Login(ctx,
		envOr("GHARBASE_EMAIL", "ram@example.com"),
		os.Getenv("GHARBASE_PASSWORD"), nil)
	var mfaErr *gharbase.MFARequiredError
	if errors.As(err, &mfaErr) {
		// Password sahi hai, session abhi nahi bana — code mango.
		fmt.Print("Authenticator code dalo: ")
		var code string
		if _, err := fmt.Scanln(&code); err != nil {
			log.Fatal(err)
		}
		user, err = gb.CompleteMFALogin(ctx, mfaErr.ChallengeToken, code)
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Namaste,", user["email"])

	// Hindi-samajhkar khoj: "kitab" se पुस्तक bhi milegi.
	page, err := gb.SearchHi(ctx, "kitabein", "title", "kitab", nil)
	if err != nil {
		log.Fatal(err)
	}
	for _, row := range page.Rows {
		fmt.Println(row["id"], row["title"])
	}

	// Realtime: 10 second tak nayi rows suno.
	streamCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	events, err := gb.Subscribe(streamCtx, "kitabein")
	if err != nil {
		log.Fatal(err)
	}
	for event := range events {
		fmt.Println("event:", event.Name, event.Data)
	}
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
