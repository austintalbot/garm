// Copyright 2022 Cloudbase Solutions SRL
//
//    Licensed under the Apache License, Version 2.0 (the "License"); you may
//    not use this file except in compliance with the License. You may obtain
//    a copy of the License at
//
//         http://www.apache.org/licenses/LICENSE-2.0
//
//    Unless required by applicable law or agreed to in writing, software
//    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
//    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
//    License for the specific language governing permissions and limitations
//    under the License.

package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"

	apiClientLogin "github.com/cloudbase/garm/client/login"
	"github.com/cloudbase/garm/cmd/garm-cli/common"
	"github.com/cloudbase/garm/cmd/garm-cli/config"
	"github.com/cloudbase/garm/params"
)

var (
	loginProfileName  string
	loginURL          string
	loginPassword     string
	loginPasswordFile string
	loginUserName     string
	loginFullName     string
	loginEmail        string
	loginOIDC         bool
	loginNoBrowser    bool
	loginToken        string
	loginSVIDToken    string
	loginSVIDFile     string
	loginSVIDCert     string
	loginSVIDKey      string
	loginCACert       string
)

// runnerCmd represents the runner command
var profileCmd = &cobra.Command{
	Use:          "profile",
	SilenceUsage: false,
	Short:        "Add, delete or update profiles",
	Long:         `Creates, deletes or updates bearer tokens for profiles.`,
	Run:          nil,
}

var profileListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List profiles",
	Long: `List profiles.

This command will list all currently defined profiles in the local configuration
file of the garm client.
`,
	SilenceUsage: true,
	RunE: func(_ *cobra.Command, _ []string) error {
		if needsInit {
			return errNeedsInitError
		}

		if cfg == nil {
			return nil
		}

		formatProfiles(cfg.Managers)

		return nil
	},
}

var profileDeleteCmd = &cobra.Command{
	Use:          "delete",
	Aliases:      []string{"remove", "rm", "del"},
	Short:        "Delete profile",
	Long:         `Delete a profile from the local CLI configuration.`,
	SilenceUsage: true,
	RunE: func(_ *cobra.Command, args []string) error {
		if needsInit {
			return errNeedsInitError
		}

		if len(args) == 0 {
			return fmt.Errorf("requires a profile name")
		}

		if err := cfg.DeleteProfile(args[0]); err != nil {
			return err
		}

		if err := cfg.SaveConfig(); err != nil {
			return err
		}
		return nil
	},
}

var poolSwitchCmd = &cobra.Command{
	Use:          "switch",
	Short:        "Switch to a different profile",
	Long:         `Switch the CLI to a different profile.`,
	SilenceUsage: true,
	RunE: func(_ *cobra.Command, args []string) error {
		if needsInit {
			return errNeedsInitError
		}

		if len(args) == 0 {
			return fmt.Errorf("requires a profile name")
		}

		if cfg != nil {
			if !cfg.HasManager(args[0]) {
				return fmt.Errorf("a profile with name %s does not exist", args[0])
			}
		}

		cfg.ActiveManager = args[0]

		if err := cfg.SaveConfig(); err != nil {
			return fmt.Errorf("error saving config: %s", err)
		}

		return nil
	},
}

var profileAddCmd = &cobra.Command{
	Use:          "add",
	Aliases:      []string{"create"},
	Short:        "Add profile",
	Long:         `Create a profile for a new garm installation.`,
	SilenceUsage: true,
	RunE: func(_ *cobra.Command, _ []string) error {
		if cfg != nil {
			if cfg.HasManager(loginProfileName) {
				return fmt.Errorf("a manager with name %s already exists in your local config", loginProfileName)
			}
		}

		baseURL := strings.TrimSuffix(loginURL, "/")
		extOpts := externalAuthOptions{
			useOIDC:       loginOIDC,
			noBrowser:     loginNoBrowser,
			bearerToken:   loginToken,
			svidToken:     loginSVIDToken,
			svidTokenFile: loginSVIDFile,
			svidCertPath:  loginSVIDCert,
			svidKeyPath:   loginSVIDKey,
			caCertPath:    loginCACert,
		}

		var token string
		if extOpts.isExternal() {
			var err error
			token, err = authenticateExternal(baseURL, extOpts)
			if err != nil {
				return err
			}
		} else {
			if err := resolvePasswordFile(); err != nil {
				return err
			}

			if err := promptUnsetLoginVariables(); err != nil {
				return err
			}

			initAPIClient(baseURL, "")

			newLoginParamsReq := apiClientLogin.NewLoginParams()
			newLoginParamsReq.Body = params.PasswordLoginParams{
				Username: loginUserName,
				Password: loginPassword,
			}
			resp, err := apiCli.Login.Login(newLoginParamsReq, authToken)
			if err != nil {
				return err
			}
			token = resp.Payload.Token
		}

		cfg.Managers = append(cfg.Managers, config.Manager{
			Name:    loginProfileName,
			BaseURL: baseURL,
			Token:   token,
		})
		cfg.ActiveManager = loginProfileName

		if err := cfg.SaveConfig(); err != nil {
			return err
		}
		return nil
	},
}

var profileLoginCmd = &cobra.Command{
	Use:   "login",
	Short: "Refresh bearer token for profile",
	Long: `Logs into an existing garm installation.

This command will refresh the bearer token associated with an already defined garm
installation, by performing a login.
	`,
	SilenceUsage: true,
	RunE: func(_ *cobra.Command, _ []string) error {
		if needsInit {
			return errNeedsInitError
		}

		if cfg == nil {
			// We should probably error out here
			return nil
		}

		extOpts := externalAuthOptions{
			useOIDC:       loginOIDC,
			noBrowser:     loginNoBrowser,
			bearerToken:   loginToken,
			svidToken:     loginSVIDToken,
			svidTokenFile: loginSVIDFile,
			svidCertPath:  loginSVIDCert,
			svidKeyPath:   loginSVIDKey,
			caCertPath:    loginCACert,
		}

		var token string
		if extOpts.isExternal() {
			var err error
			token, err = authenticateExternal(mgr.BaseURL, extOpts)
			if err != nil {
				return err
			}
		} else {
			if err := resolvePasswordFile(); err != nil {
				return err
			}

			if err := promptUnsetLoginVariables(); err != nil {
				return err
			}

			newLoginParamsReq := apiClientLogin.NewLoginParams()
			newLoginParamsReq.Body = params.PasswordLoginParams{
				Username: loginUserName,
				Password: loginPassword,
			}

			resp, err := apiCli.Login.Login(newLoginParamsReq, authToken)
			if err != nil {
				return err
			}
			token = resp.Payload.Token
		}

		if err := cfg.SetManagerToken(mgr.Name, token); err != nil {
			return fmt.Errorf("error saving new token: %s", err)
		}

		if err := cfg.SaveConfig(); err != nil {
			return fmt.Errorf("error saving config: %s", err)
		}

		return nil
	},
}

func init() {
	profileLoginCmd.Flags().StringVarP(&loginUserName, "username", "u", "", "Username to log in as")
	profileLoginCmd.Flags().StringVarP(&loginPassword, "password", "p", "", "The user passowrd")
	profileLoginCmd.Flags().StringVar(&loginPasswordFile, "password-file", "", "Path to a file containing the user password")
	profileLoginCmd.Flags().BoolVar(&loginOIDC, "oidc", false, "Authenticate via Microsoft Entra ID (OIDC) in a browser")
	profileLoginCmd.Flags().BoolVar(&loginNoBrowser, "no-browser", false, "Do not automatically open the browser during --oidc login")
	profileLoginCmd.Flags().StringVar(&loginToken, "token", "", "Store an existing GARM JWT bearer token directly")
	profileLoginCmd.Flags().StringVar(&loginSVIDToken, "svid-token", "", "SPIRE JWT-SVID to exchange for a GARM JWT")
	profileLoginCmd.Flags().StringVar(&loginSVIDFile, "svid-token-file", "", "Path to a file containing a SPIRE JWT-SVID")
	profileLoginCmd.Flags().StringVar(&loginSVIDCert, "svid-cert", "", "Path to a SPIRE X.509-SVID client certificate (PEM)")
	profileLoginCmd.Flags().StringVar(&loginSVIDKey, "svid-key", "", "Path to a SPIRE X.509-SVID private key (PEM)")
	profileLoginCmd.Flags().StringVar(&loginCACert, "ca-cert", "", "Path to a CA certificate bundle (PEM) for TLS verification")
	profileLoginCmd.MarkFlagsMutuallyExclusive("password", "password-file")
	profileLoginCmd.MarkFlagsMutuallyExclusive("svid-token", "svid-token-file")

	profileAddCmd.Flags().StringVarP(&loginProfileName, "name", "n", "", "A name for this runner manager")
	profileAddCmd.Flags().StringVarP(&loginURL, "url", "a", "", "The base URL for the runner manager API")
	profileAddCmd.Flags().StringVarP(&loginUserName, "username", "u", "", "Username to log in as")
	profileAddCmd.Flags().StringVarP(&loginPassword, "password", "p", "", "The user passowrd")
	profileAddCmd.Flags().StringVar(&loginPasswordFile, "password-file", "", "Path to a file containing the user password")
	profileAddCmd.Flags().BoolVar(&loginOIDC, "oidc", false, "Authenticate via Microsoft Entra ID (OIDC) in a browser")
	profileAddCmd.Flags().BoolVar(&loginNoBrowser, "no-browser", false, "Do not automatically open the browser during --oidc login")
	profileAddCmd.Flags().StringVar(&loginToken, "token", "", "Store an existing GARM JWT bearer token directly")
	profileAddCmd.Flags().StringVar(&loginSVIDToken, "svid-token", "", "SPIRE JWT-SVID to exchange for a GARM JWT")
	profileAddCmd.Flags().StringVar(&loginSVIDFile, "svid-token-file", "", "Path to a file containing a SPIRE JWT-SVID")
	profileAddCmd.Flags().StringVar(&loginSVIDCert, "svid-cert", "", "Path to a SPIRE X.509-SVID client certificate (PEM)")
	profileAddCmd.Flags().StringVar(&loginSVIDKey, "svid-key", "", "Path to a SPIRE X.509-SVID private key (PEM)")
	profileAddCmd.Flags().StringVar(&loginCACert, "ca-cert", "", "Path to a CA certificate bundle (PEM) for TLS verification")
	profileAddCmd.MarkFlagsMutuallyExclusive("password", "password-file")
	profileAddCmd.MarkFlagsMutuallyExclusive("svid-token", "svid-token-file")
	profileAddCmd.MarkFlagRequired("name") //nolint
	profileAddCmd.MarkFlagRequired("url")  //nolint

	profileCmd.AddCommand(
		profileListCmd,
		profileLoginCmd,
		poolSwitchCmd,
		profileDeleteCmd,
		profileAddCmd,
	)

	rootCmd.AddCommand(profileCmd)
}

func formatProfiles(profiles []config.Manager) {
	if outputFormat == common.OutputFormatJSON {
		printAsJSON(profiles)
		return
	}
	t := table.NewWriter()
	header := table.Row{"Name", "Base URL"}
	t.AppendHeader(header)

	for _, profile := range profiles {
		name := profile.Name
		if profile.Name == mgr.Name {
			name = fmt.Sprintf("%s (current)", name)
		}
		t.AppendRow(table.Row{name, profile.BaseURL})
		t.AppendSeparator()
	}
	fmt.Println(t.Render())
}

func promptUnsetLoginVariables() error {
	var err error
	if loginUserName == "" {
		loginUserName, err = common.PromptString("Username")
		if err != nil {
			return err
		}
	}

	if loginPassword == "" {
		loginPassword, err = common.PromptPassword("Password", "")
		if err != nil {
			return err
		}
	}
	return nil
}

// resolvePasswordFile sets loginPassword to the contents of the file given via
// --password-file. It is a no-op if the flag was not set. The flag is mutually
// exclusive with --password, so this never overwrites a password that was
// passed on the command line.
func resolvePasswordFile() error {
	if loginPasswordFile == "" {
		return nil
	}

	passwd, err := readPasswordFile(loginPasswordFile)
	if err != nil {
		return err
	}
	loginPassword = passwd

	return nil
}

func readPasswordFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("reading password file: %w", err)
	}

	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "warning: password file %s is readable by users other than the owner (mode %#o)\n", path, perm)
	}

	contents, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading password file: %w", err)
	}

	passwd := strings.TrimRight(string(contents), "\r\n")
	if passwd == "" {
		return "", fmt.Errorf("password file %s is empty", path)
	}

	return passwd, nil
}
