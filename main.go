package main

import (
	"fmt"
	"net"
	"time"

	"github.com/manningwu07/httpFromTCP/httpmini"
	"github.com/manningwu07/httpFromTCP/tlsmini"
)

func runServer(done chan struct{}) {
	priv, err := tlsmini.GenerateRSA(1024)
	if err != nil {
		panic(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:9443")
	if err != nil {
		panic(err)
	}
	fmt.Println("[srv] listening on 127.0.0.1:9443")
	go func() {
		<-done
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			fmt.Println("accept:", err)
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			sc, err := tlsmini.ServerHandshake(c, tlsmini.ServerConfig{RSAPriv: priv})
			if err != nil {
				fmt.Println("[srv] hs error:", err)
				return
			}
			reqBytes, err := sc.ReadAppData()
			if err != nil {
				fmt.Println("[srv] read app:", err)
				return
			}
			req, err := httpmini.ParseRequest(reqBytes)
			if err != nil {
				fmt.Println("[srv] bad http:", err)
				body := []byte("mini-https BAD: " + req.Path + "\n")
				resp := httpmini.BuildResponse(400, map[string]string{"Server": "mini"}, body)
				sc.WriteAppData(resp)
				return
			}
			body := []byte("mini-https OK: " + req.Path + "\n")
			resp := httpmini.BuildResponse(200, map[string]string{"Server": "mini"}, body)
			if err := sc.WriteAppData(resp); err != nil {
				fmt.Println("[srv] write app:", err)
				return
			}
			fmt.Println("[srv] done.")
		}(conn)
	}
}

func runClient() error {
	time.Sleep(200 * time.Millisecond) // give server a moment
	conn, err := net.Dial("tcp", "127.0.0.1:9443")
	if err != nil {
		return err
	}
	defer conn.Close()

	sc, err := tlsmini.ClientHandshake(conn, tlsmini.ClientConfig{})
	if err != nil {
		return err
	}
	fmt.Println("[cli] handshake complete, sending HTTP request")
	req := []byte("GET /demo HTTP/1.1\r\nHost: localhost\r\nUser-Agent: mini\r\n\r\n")
	if err := sc.WriteAppData(req); err != nil {
		return err
	}
	resp, err := sc.ReadAppData()
	if err != nil {
		return err
	}
	fmt.Println("[cli] got response:")
	fmt.Println(string(resp))
	return nil
}

func main() {
	done := make(chan struct{})
	go runServer(done)

	if err := runClient(); err != nil {
		fmt.Println("[cli] error:", err)
	}
	close(done)
}