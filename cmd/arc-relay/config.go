package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"

	"go.yaml.in/yaml/v3"
)

// defaultConfig is the configuration file arc-relay reads when -config is
// not given. Its absence is no error: the flags' defaults then apply.
const defaultConfig = "/etc/arc/relay.yaml"

// repeatable names the run flags that accumulate, so a list may set them.
var repeatable = map[string]bool{"deny": true}

// configFlag registers -config on fs.
func configFlag(fs *flag.FlagSet) *string {
	return fs.String("config", defaultConfig, "YAML configuration file: its keys are run's flag names, nested maps joining with '-' (tls: {listen: ...} sets -tls-listen), "+
		"and flags given on the command line override it. A missing default file is ignored; -config '' reads none")
}

// setting is one configuration value or list, with where it was set.
type setting struct {
	values []string
	line   int
	list   bool
}

// config is a configuration file's settings, by flag name.
type config struct {
	path     string
	settings map[string]setting
}

// readConfig reads the configuration at path: none for "", nor for a
// missing file unless explicit (named with -config).
func readConfig(path string, explicit bool) (*config, error) {
	c := &config{path: path, settings: map[string]setting{}}
	if path == "" {
		return c, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && !explicit {
		c.path = ""
		return c, nil
	}
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(doc.Content) == 0 {
		return c, nil // empty
	}
	if err := c.add("", doc.Content[0]); err != nil {
		return nil, err
	}
	return c, nil
}

// add records the settings of mapping m, its keys prefixed by prefix.
func (c *config) add(prefix string, m *yaml.Node) error {
	m = resolve(m)
	if m.Kind != yaml.MappingNode {
		return c.errorf(m, "want a map of settings")
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], resolve(m.Content[i+1])
		if k.Kind != yaml.ScalarNode || k.Value == "" {
			return c.errorf(k, "want a setting's name")
		}
		name := k.Value
		if prefix != "" {
			name = prefix + "-" + name
		}
		if v.Kind == yaml.MappingNode {
			if err := c.add(name, v); err != nil {
				return err
			}
			continue
		}
		if prev, ok := c.settings[name]; ok {
			return c.errorf(k, "%s set again (first at line %d)", name, prev.line)
		}
		s := setting{line: k.Line}
		switch v.Kind {
		case yaml.ScalarNode:
			if v.Tag == "!!null" {
				return c.errorf(v, "%s has no value", name)
			}
			s.values = []string{v.Value}
		case yaml.SequenceNode:
			s.list = true
			for _, e := range v.Content {
				if e = resolve(e); e.Kind != yaml.ScalarNode || e.Tag == "!!null" {
					return c.errorf(e, "%s: want a list of values", name)
				}
				s.values = append(s.values, e.Value)
			}
		default:
			return c.errorf(v, "%s: want a value", name)
		}
		c.settings[name] = s
	}
	return nil
}

// resolve follows an alias to its anchored node.
func resolve(n *yaml.Node) *yaml.Node {
	for n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

func (c *config) errorf(n *yaml.Node, format string, args ...any) error {
	return fmt.Errorf("%s:%d: %s", c.path, n.Line, fmt.Sprintf(format, args...))
}

// apply sets fs's flags from the configuration, except -config and those
// given on the command line. A setting no flag has is an error, so a typo
// is not silently ignored.
func (c *config) apply(fs *flag.FlagSet) error {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	names := make([]string, 0, len(c.settings))
	for name := range c.settings {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return c.settings[names[i]].line < c.settings[names[j]].line })
	for _, name := range names {
		s := c.settings[name]
		switch {
		case name == "config":
			return fmt.Errorf("%s:%d: config cannot name another configuration", c.path, s.line)
		case fs.Lookup(name) == nil:
			return fmt.Errorf("%s:%d: unknown setting %s", c.path, s.line, name)
		case s.list && !repeatable[name]:
			return fmt.Errorf("%s:%d: %s takes one value, not a list", c.path, s.line, name)
		case given[name]:
			continue
		}
		for _, v := range s.values {
			if err := fs.Set(name, v); err != nil {
				return fmt.Errorf("%s:%d: %s: %w", c.path, s.line, name, err)
			}
		}
	}
	return nil
}

// loadConfig parses args into fs, then sets from the configuration (-config,
// as configFlag registered it) the flags args did not give. It returns the
// file read, if any.
func loadConfig(fs *flag.FlagSet, path *string, args []string) (string, error) {
	fs.Parse(args)
	explicit := false
	fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "config" })
	c, err := readConfig(*path, explicit)
	if err != nil {
		return "", err
	}
	return c.path, c.apply(fs)
}

// sharedConfig sets an operator command's flags from the relay's
// configuration (its -config), each (by command flag) from the run
// setting it mirrors, such as control from accounts-control, unless given
// on the command line. The configuration's other settings are run's, and
// are not checked here.
func sharedConfig(fs *flag.FlagSet, path string, mirrors map[string]string) error {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	c, err := readConfig(path, given["config"])
	if err != nil {
		return err
	}
	for flagName, name := range mirrors {
		s, ok := c.settings[name]
		if given[flagName] || !ok {
			continue
		}
		if s.list {
			return fmt.Errorf("%s:%d: %s takes one value, not a list", c.path, s.line, name)
		}
		if err := fs.Set(flagName, s.values[0]); err != nil {
			return fmt.Errorf("%s:%d: %s: %w", c.path, s.line, name, err)
		}
	}
	return nil
}
