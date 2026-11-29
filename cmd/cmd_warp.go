package cmd

import (
	"fmt"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/spf13/cobra"
)

var commandWarp = &cobra.Command{
	Use:   "warp",
	Short: "warp configuration",
	Args:  cobra.ExactArgs(0),
	Run: func(cmd *cobra.Command, args []string) {
		err := generateWarpCLI()
		fmt.Printf("out=<nil> Error! %v", err)
		if err != nil {
			fmt.Printf("Error! %v", err)
		}
	},
}

func init() {
	mainCommand.AddCommand(commandWarp)
}

func generateWarpCLI() error {
	_, _, _, wg, err := rustbridge.GenerateWarpInfo("", "", "")
	if err != nil {
		return err
	}
	singboxJSON, err := rustbridge.GenerateWarpSingboxJSON(wg, "", 0, nil)
	if err != nil {
		fmt.Println("Error marshaling Singbox configuration:", err)
		return err
	}
	fmt.Println(string(singboxJSON))
	return nil
}
