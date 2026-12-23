package main

import (
	"fmt"
	"time"
)

func main() {

	// Param args for Resolve
	domainName := "github.com"
	recordType := A

	// Resolver
	var times []time.Duration
	for range 2 {
		initTime := time.Now()
		resp, err := resolve(domainName, recordType, 1, 0)
		if err != nil {
			fmt.Println(err)
		}

		finalTime := time.Since(initTime)
		times = append(times, finalTime)

		fmt.Println(finalTime)
		fmt.Printf("The IP for %s is: %s\n", domainName, resp)
		time.Sleep(1 * time.Second)
	}

	fmt.Printf("Cache hit was %.0fx faster\n", float64(times[0])/float64(times[1]))
}
