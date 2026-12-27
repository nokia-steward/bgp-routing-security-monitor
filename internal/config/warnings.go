package config

// Warnings lists settings that the config accepts but RAVEN does not act
// on yet, so that a config which looks complete does not silently do
// nothing. raven serve logs each one as a WARN; raven config check prints
// them. They do not stop RAVEN from starting.
func Warnings(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	var out []string
	if cfg.Outputs.Kafka != nil {
		out = append(out, "outputs.kafka is not implemented yet: nothing is published to Kafka (see issue #168)")
	}
	if cfg.Outputs.File != nil {
		out = append(out, "outputs.file is not implemented yet: nothing is written to the file (see issue #168)")
	}
	if cfg.BMP.Kafka != nil {
		out = append(out, "bmp.kafka is not implemented yet: BMP is read only from the embedded receiver (bmp.listen)")
	}
	return out
}
