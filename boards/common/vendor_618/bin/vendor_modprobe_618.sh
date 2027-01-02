#!/vendor/bin/sh
# Strictly gate Linux 6.18 module loading; safe no-op on 5.15 / 4.19.
read -r linux label release rest < /proc/version || exit 1
case "$linux $label $release" in
    'Linux version 6.18.'*)
        if [ "$1" = "--from-load" ] && [ -n "$2" ]; then
            dir="$2"
            shift 2
            if [ -r "$dir/modules.load" ]; then
                mods=""
                while IFS= read -r line || [ -n "$line" ]; do
                    case "$line" in
                        ""|\#*) continue ;;
                    esac
                    line="${line%.ko}"
                    mods="$mods $line"
                done < "$dir/modules.load"
                if [ -n "$mods" ]; then
                    # shellcheck disable=SC2086
                    exec /vendor/bin/modprobe -a -d "$dir" $mods
                fi
            fi
            [ "$#" -gt 0 ] && exec /vendor/bin/modprobe -a -d "$dir" "$@"
            exit 0
        fi
        if [ "$1" = "--if-present" ] && [ -n "$2" ] && [ -n "$3" ]; then
            dir="$2"
            mod="$3"
            shift 3
            [ -f "$dir/$mod.ko" ] || exit 0
            exec /vendor/bin/modprobe -a -d "$dir" "$mod" "$@"
        fi
        exec /vendor/bin/modprobe "$@"
        ;;
esac
exit 0
