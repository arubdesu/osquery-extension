package main

import (
	"flag"
	"log"
	"runtime"
	"time"

	"github.com/macadmins/osquery-extension/tables/sofa"

	"github.com/apache/thrift/lib/go/thrift"
	osquery "github.com/osquery/osquery-go"
)

var Version = "0"

func main() {
	var (
		flSocketPath = flag.String("socket", "", "")
		flTimeout    = flag.Int("timeout", 0, "")
		_            = flag.Int("interval", 0, "")
		_            = flag.Bool("verbose", false, "")
	)
	flag.Parse()

	// allow for osqueryd to create the socket path otherwise it will error
	time.Sleep(3 * time.Second)

	if Version == "" {
		panic("Version not set")
	}

	useragent := sofa.BuildUserAgent(Version)
	sofaOpts := []sofa.Option{
		sofa.WithUserAgent(useragent),
	}

	server, err := osquery.NewExtensionManagerServer(
		"macadmins_extension",
		*flSocketPath,
		osquery.ServerTimeout(time.Duration(*flTimeout)*time.Second),
		// Buffered, so a large result is written in 16 KiB batches rather than one write per
		// Thrift primitive, as kolide/launcher does.
		osquery.WithTransportFactory(thrift.NewTBufferedTransportFactory(16*1024)),
	)
	if err != nil {
		log.Fatalf("Error creating extension: %s\n", err)
	}

	// tablePlugins in plugins.go lists every table and the platforms it is registered on.
	for _, p := range tablePlugins(runtime.GOOS, *flSocketPath, sofaOpts) {
		server.RegisterPlugin(p)
	}

	// Start the server. It will run forever unless an error bubbles up.
	if err := server.Run(); err != nil {
		log.Fatalln(err)
	}
}
