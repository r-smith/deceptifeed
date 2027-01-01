package sshserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/r-smith/deceptifeed/internal/certutil"
	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/connlimit"
	"github.com/r-smith/deceptifeed/internal/console"
	"github.com/r-smith/deceptifeed/internal/eventdata"
	"github.com/r-smith/deceptifeed/internal/proxyproto"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
	"golang.org/x/crypto/ssh"
)

// Start launches an SSH honeypot server that logs credentials and reports
// activity to the threatfeed. All authentication attempts are rejected. It is
// not possible to "login" to the server.
//
// Start returns once the honeypot is listening. Close the returned io.Closer to
// stop accepting new connections. Open connections are left to finish.
func Start(srv *config.Server, feed *threatfeed.DB) (io.Closer, error) {
	sshConfig := &ssh.ServerConfig{}

	// Load or generate a private key and add it to the SSH configuration.
	privateKey, err := loadOrCreateKey(srv.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("ssh key failure: %w", err)
	}
	sshConfig.AddHostKey(privateKey)

	// Set the SSH server identification string advertised to clients.
	if srv.Banner == "" {
		sshConfig.ServerVersion = config.DefaultBannerSSH
	} else {
		sshConfig.ServerVersion = srv.Banner
	}

	// Start the SSH server.
	addr := net.JoinHostPort("", strconv.Itoa(int(srv.Port)))
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	listener = connlimit.New(listener, console.SSH)

	if srv.UseProxyProtocol {
		listener = &proxyproto.Listener{Listener: listener, IsTrusted: srv.TrustsProxy}
	}
	console.Info(console.SSH, "Honeypot running on port %d", srv.Port)

	go serve(listener, sshConfig, srv, feed)
	return listener, nil
}

// serve accepts incoming connections until the listener is closed.
func serve(listener net.Listener, sshConfig *ssh.ServerConfig, srv *config.Server, feed *threatfeed.DB) {
	for {
		conn, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// Pause briefly before trying again.
			time.Sleep(100 * time.Millisecond)
			continue
		}

		go handleConnection(conn, sshConfig, srv, feed)
	}
}

// handleConnection manages incoming SSH client connections. It performs the
// handshake and handles authentication callbacks.
func handleConnection(conn net.Conn, baseConfig *ssh.ServerConfig, srv *config.Server, feed *threatfeed.DB) {
	defer conn.Close()

	// Record the connection metadata.
	evt := eventdata.FromConn(conn)

	// Report and log the connection.
	reported := false
	if srv.ReportConnections && evt.CanReport(srv) {
		reported = feed.Update(evt.SourceIP)
	}
	feed.CheckAlerts(threatfeed.Connection{IP: evt.SourceIP, Port: evt.ServerPort, Type: srv.Type})
	if srv.LogConnections {
		srv.Logger.LogAttrs(context.Background(), slog.LevelInfo, "connection", evt.LogAttrs(srv, reported)...)
		console.Debug(console.SSH, "%s connected to port %d", evt.SourceIP, evt.ServerPort)
	}

	// Apply SessionTimeout as an absolute deadline for the connection.
	_ = conn.SetDeadline(time.Now().Add(time.Duration(srv.SessionTimeout) * time.Second))

	// Apply callbacks to config.
	sshConfig := configureCallbacks(baseConfig, srv, feed, &evt)

	// Perform the SSH handshake. Because all authentication attempts are
	// rejected (return an error), NewServerConn never opens a connection. No
	// further connection or channel handling is necessary.
	_, _, _, _ = ssh.NewServerConn(conn, sshConfig)
}

// configureCallbacks attaches authentication callbacks to a base SSH config.
// The callbacks update the threatfeed and log authentication attempts.
func configureCallbacks(base *ssh.ServerConfig, srv *config.Server, feed *threatfeed.DB, evt *eventdata.Connection) *ssh.ServerConfig {
	conf := *base

	// Password authentication: Update the threatfeed, log the credentials,
	// then reject the attempt.
	conf.PasswordCallback = func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		reported := false
		if srv.ReportInteractions && evt.CanReport(srv) {
			reported = feed.Update(evt.SourceIP)
		}
		feed.CheckAlerts(threatfeed.SSHLogin{
			IP:          evt.SourceIP,
			Port:        evt.ServerPort,
			Username:    conn.User(),
			Password:    string(password),
			HasPassword: true,
		})
		if srv.LogInteractions {
			d := slog.Group("event_details",
				slog.String("username", conn.User()),
				slog.String("password", string(password)),
				slog.String("ssh_client", string(conn.ClientVersion())),
				slog.String("auth_method", "password"),
			)
			srv.Logger.LogAttrs(context.Background(), slog.LevelInfo, "ssh", append(evt.LogAttrs(srv, reported), d)...)

			console.Debug(console.SSH, "%s → Username: %q Password: %q", evt.SourceIP, conn.User(), string(password))
		}

		// Insert a fixed delay, then reject the authentication attempt.
		time.Sleep(2 * time.Second)
		return nil, fmt.Errorf("invalid username or password")
	}

	// Publickey authentication: Update the threatfeed, log the key hash
	// and username, then reject the attempt. Note: The logged key is unverified
	// because the login is rejected before the client proves key ownership.
	conf.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		reported := false
		if srv.ReportInteractions && evt.CanReport(srv) {
			reported = feed.Update(evt.SourceIP)
		}
		feed.CheckAlerts(threatfeed.SSHLogin{
			IP:       evt.SourceIP,
			Port:     evt.ServerPort,
			Username: conn.User(),
		})
		if srv.LogInteractions {
			d := slog.Group("event_details",
				slog.String("username", conn.User()),
				slog.String("ssh_client", string(conn.ClientVersion())),
				slog.String("auth_method", "publickey"),
				slog.Group("publickey",
					slog.String("type", key.Type()),
					slog.String("fingerprint_sha256", ssh.FingerprintSHA256(key)),
					slog.Bool("is_verified", false),
				),
			)
			srv.Logger.LogAttrs(context.Background(), slog.LevelInfo, "ssh", append(evt.LogAttrs(srv, reported), d)...)

			console.Debug(console.SSH, "%s → Username: %q (publickey authentication)", evt.SourceIP, conn.User())
		}

		// Reject the authentication attempt.
		return nil, fmt.Errorf("permission denied")
	}

	return &conf
}

// loadOrCreateKey attempts to load an SSH private key from the given path.
// If the path is empty or the file doesn't exist, it generates a new Ed25519
// key, saves it (if a path is provided), and returns an ssh.Signer.
func loadOrCreateKey(path string) (ssh.Signer, error) {
	if path != "" {
		signer, err := loadKey(path)
		if err == nil {
			return signer, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	// Generate a new key because no existing key was found.
	return createKey(path)
}

// loadKey reads a private key from the filesystem and parses it into an
// ssh.Signer.
func loadKey(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(data)
}

// createKey generates a new Ed25519 key and converts it to an ssh.Signer. If a
// path is given, it attempts to save the key to disk.
func createKey(path string) (ssh.Signer, error) {
	console.Info(console.SSH, "Creating a private key...")

	priv, err := certutil.GenerateEd25519Key(path)
	if err != nil {
		if _, ok := errors.AsType[*certutil.SaveError](err); ok {
			console.Warning(console.SSH, "Couldn't save the private key, so a new one will be created on the next start: %v", err)
			return ssh.NewSignerFromKey(priv)
		}
		return nil, err
	}

	if path != "" {
		console.Info(console.SSH, "Private key saved to '%s'", path)
	}

	return ssh.NewSignerFromKey(priv)
}
