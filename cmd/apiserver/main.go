// SPDX-License-Identifier: Apache-2.0

// Command valence-apiserver serves the aggregated API agility.valence.isochore.github.io/v1alpha1.
package main

import (
	"fmt"
	"os"

	"github.com/spf13/pflag"
	genericapiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/component-base/logs"
	logsapi "k8s.io/component-base/logs/api/v1"
	_ "k8s.io/component-base/logs/json/register"
	"k8s.io/klog/v2"

	"github.com/isochore/valence/internal/apiserver"
)

func main() {
	opts := apiserver.NewOptions()
	logCfg := logsapi.NewLoggingConfiguration()
	logCfg.Format = logsapi.JSONLogFormat
	fs := pflag.NewFlagSet("valence-apiserver", pflag.ExitOnError)
	opts.AddFlags(fs)
	logsapi.AddFlags(logCfg, fs)
	logs.AddFlags(fs, logs.SkipLoggingConfigurationFlags())
	_ = fs.Parse(os.Args[1:])

	logs.InitLogs()
	if err := logsapi.ValidateAndApply(logCfg, nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	err := opts.Run(genericapiserver.SetupSignalContext())
	if err != nil {
		klog.ErrorS(err, "valence-apiserver failed")
	}
	logs.FlushLogs()
	if err != nil {
		os.Exit(1)
	}
}
