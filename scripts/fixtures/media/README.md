Generated test audio, not Windows ISO content.

`ffmpeg -f lavfi -i sine=frequency=440:duration=0.3:sample_rate=48000 -ac 2 -codec:a libmp3lame -b:a 96k -write_xing 0 -map_metadata -1 tone-440hz.mp3`
