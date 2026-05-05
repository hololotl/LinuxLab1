package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jung-kurt/gofpdf"
)

type Bldd struct {
	dir        string
	out        string
	targetLibs map[string]struct{}
	resMap     map[string]map[string][]string
}

type LibInfo struct {
	Name  string
	Files []string
}

func NewBldd(dir, out string, libs []string) *Bldd {
	targets := make(map[string]struct{}, len(libs))
	for _, lib := range libs {
		lib = strings.TrimSpace(lib)
		if lib != "" {
			targets[lib] = struct{}{}
		}
	}

	return &Bldd{
		dir:        dir,
		out:        out,
		targetLibs: targets,
		resMap:     make(map[string]map[string][]string),
	}
}

func main() {
	dir := flag.String("dir", ".", "Directory to scan")
	out := flag.String("out", "report.txt", "Output file")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [flags] [library ...]\n\n", os.Args[0])
		fmt.Fprintln(flag.CommandLine.Output(), "Backward ldd report generator for ELF executables.")
		fmt.Fprintln(flag.CommandLine.Output(), "")
		fmt.Fprintln(flag.CommandLine.Output(), "Flags:")
		flag.PrintDefaults()
		fmt.Fprintln(flag.CommandLine.Output(), "")
		fmt.Fprintln(flag.CommandLine.Output(), "Examples:")
		fmt.Fprintf(flag.CommandLine.Output(), "  %s -dir /home -out report.txt\n", os.Args[0])
		fmt.Fprintf(flag.CommandLine.Output(), "  %s -dir /home -out report.pdf\n", os.Args[0])
		fmt.Fprintf(flag.CommandLine.Output(), "  %s -dir /usr/bin libc.so.6\n", os.Args[0])
		fmt.Fprintf(flag.CommandLine.Output(), "  %s -dir /opt -out report.txt libc.so.6 libstdc++.so.6\n", os.Args[0])
	}
	flag.Parse()

	bldd := NewBldd(*dir, *out, flag.Args())
	if err := bldd.Run(); err != nil {
		log.Fatal(err)
	}
}

func (b *Bldd) Run() error {
	if err := b.scan(); err != nil {
		return err
	}
	return b.writeReport(b.resMap, b.out)
}

func (b *Bldd) scan() error {
	files, err := b.scanDir(b.dir)
	if err != nil {
		return err
	}
	log.Printf("Found %d files", len(files))
	i := 0
	for _, file := range files {
		arch := b.getArch(file)
		if arch == "" {
			continue
		}

		if _, ok := b.resMap[arch]; !ok {
			b.resMap[arch] = make(map[string][]string)
		}

		libs := b.getLibs(file)
		for _, lib := range libs {
			if !b.matchesTarget(lib) {
				continue
			}
			b.resMap[arch][lib] = append(b.resMap[arch][lib], file)
		}
		if i%100 == 0 && i != 0 {
			log.Printf("%d files", i)
		}
		i += 1
	}

	return nil
}

func (b *Bldd) writeReport(data map[string]map[string][]string, out string) error {
	lines := b.renderReportLines(data)
	ext := strings.ToLower(filepath.Ext(out))
	if ext == ".pdf" {
		return writePDFReport(lines, out)
	}

	return writeTextReport(lines, out)
}

func (b *Bldd) renderReportLines(data map[string]map[string][]string) []string {
	lines := []string{fmt.Sprintf("Report on dynamic used libraries by ELF executables on %s", b.dir)}

	archs := make([]string, 0, len(data))
	for arch := range data {
		archs = append(archs, arch)
	}
	sort.Strings(archs)

	for _, arch := range archs {
		lines = append(lines, fmt.Sprintf("---------- %s ----------", archDisplayName(arch)))

		sorted := b.sortLibs(data[arch])
		for _, lib := range sorted {
			sort.Strings(lib.Files)
			lines = append(lines, fmt.Sprintf("%s (%d execs)", lib.Name, len(lib.Files)))
			for _, file := range lib.Files {
				lines = append(lines, fmt.Sprintf("-> %s", file))
			}
		}
	}

	return lines
}

func writeTextReport(lines []string, out string) error {
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()

	bw := bufio.NewWriter(f)
	for _, line := range lines {
		if _, err := io.WriteString(bw, line+"\n"); err != nil {
			return err
		}
	}

	if err := bw.Flush(); err != nil {
		return err
	}

	return nil
}

func writePDFReport(lines []string, out string) error {
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetAutoPageBreak(true, 12)
	pdf.AddPage()
	pdf.SetFont("Courier", "", 10)

	for _, line := range lines {
		pdf.MultiCell(0, 5, line, "", "L", false)
	}

	return pdf.OutputFileAndClose(out)
}

func (b *Bldd) sortLibs(m map[string][]string) []LibInfo {
	libs := make([]LibInfo, 0, len(m))
	for k, v := range m {
		libs = append(libs, LibInfo{Name: k, Files: v})
	}

	sort.Slice(libs, func(i, j int) bool {
		if len(libs[i].Files) == len(libs[j].Files) {
			return libs[i].Name < libs[j].Name
		}
		return len(libs[i].Files) > len(libs[j].Files)
	})

	return libs
}

func (b *Bldd) scanDir(root string) ([]string, error) {
	var files []string

	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if !info.IsDir() && b.isELF(path) {
			files = append(files, path)
		}
		return nil
	})

	return files, err
}

func (b *Bldd) isELF(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	magic := make([]byte, 4)
	if _, err := f.Read(magic); err != nil {
		return false
	}

	return string(magic) == "\x7fELF"
}

func (b *Bldd) getArch(path string) string {
	cmd := exec.Command("readelf", "-h", path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return ""
	}

	s := strings.ToLower(string(out))
	switch {
	case strings.Contains(s, "x86-64") || strings.Contains(s, "amd x86-64"):
		return "x86_64"
	case strings.Contains(s, "80386"):
		return "x86"
	case strings.Contains(s, "aarch64"):
		return "aarch64"
	case strings.Contains(s, "arm"):
		return "armv7"
	default:
		return ""
	}
}

func (b *Bldd) getLibs(path string) []string {
	cmd := exec.Command("ldd", path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		output := strings.ToLower(string(out))
		if strings.Contains(output, "not a dynamic executable") || strings.Contains(output, "statically linked") {
			return nil
		}
	}

	lines := strings.Split(string(out), "\n")
	libs := make([]string, 0, len(lines))
	seen := make(map[string]struct{})

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(line, "not a dynamic executable") || strings.Contains(line, "statically linked") {
			continue
		}

		name := ""
		if idx := strings.Index(line, "=>"); idx >= 0 {
			name = strings.TrimSpace(line[:idx])
		} else {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				name = fields[0]
			}
		}

		name = filepath.Base(name)
		if name == "" || name == "linux-vdso.so.1" || !strings.Contains(name, ".so") {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		libs = append(libs, name)
	}

	return libs
}

func (b *Bldd) matchesTarget(lib string) bool {
	if len(b.targetLibs) == 0 {
		return true
	}
	_, ok := b.targetLibs[lib]
	return ok
}

func archDisplayName(arch string) string {
	switch arch {
	case "x86":
		return "i386 (x86)"
	case "x86_64":
		return "x86-64"
	case "armv7":
		return "armv7"
	case "aarch64":
		return "aarch64"
	default:
		return arch
	}
}
