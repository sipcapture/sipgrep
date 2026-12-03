# bash completion for sipgrep 3 (sn and cli modes)

_sipgrep_devices() {
    local d
    d=$(ls /sys/class/net 2>/dev/null || ifconfig -l 2>/dev/null)
    COMPREPLY=($(compgen -W "any $d" -- "$cur"))
}

_sipgrep() {
    local cur prev words cword mode=sn i
    _init_completion 2>/dev/null || {
        cur=${COMP_WORDS[COMP_CWORD]}
        prev=${COMP_WORDS[COMP_CWORD-1]}
        cword=$COMP_CWORD
        words=("${COMP_WORDS[@]}")
    }

    for ((i = 1; i < cword; i++)); do
        case ${words[i]} in
        cli | sn) mode=${words[i]}; break ;;
        -*) break ;;
        esac
    done

    if [[ $mode == sn ]]; then
        case $prev in
        -I | --input | -O | --output | -T | --text | -k | --keyfile | --keylog | -f | --config)
            COMPREPLY=($(compgen -f -- "$cur")); return ;;
        -d | --device) _sipgrep_devices; return ;;
        -H | --eep-send | -L | --eep-listen)
            COMPREPLY=($(compgen -W "udp: tcp:" -- "$cur")); compopt -o nospace 2>/dev/null; return ;;
        -B | --buffer | -l | --limit | -e | --rtpengine | --output-size | --output-files) return ;;
        esac
        if [[ $cur == -* ]]; then
            COMPREPLY=($(compgen -W "-h --help -V --version -d --device -I --input -O --output
                -B --buffer -c --calls -r --rtp -m --media-only -e --rtpengine -P --esp
                -l --limit -i --icase -v --invert -N --no-interface -q --quiet -D --dump-config
                -f --config -F --no-config -T --text -R --rotate -t --telephone-event
                -H --eep-send -L --eep-listen -E --eep-parse -k --keyfile --keylog --no-rtp
                --output-size --output-files --text-sort" -- "$cur"))
        elif ((cword == 1)); then
            COMPREPLY=($(compgen -W "cli sn" -- "$cur"))
        fi
        return
    fi

    case $prev in
    -I | -O | -F) COMPREPLY=($(compgen -f -- "$cur")); return ;;
    -d) _sipgrep_devices; return ;;
    -q | -Q) COMPREPLY=($(compgen -W "duration: filesize:" -- "$cur")); compopt -o nospace 2>/dev/null; return ;;
    -H | -L) COMPREPLY=($(compgen -W "udp: tcp:" -- "$cur")); compopt -o nospace 2>/dev/null; return ;;
    -n | -A | -s | -S | -c | -f | -t | -P | -j | -z | -K) return ;;
    esac
    if [[ $cur == -* ]]; then
        COMPREPLY=($(compgen -W "-h -V -e -i -x -v -w -p -l -D -T -m -M -I -O -n -A -s -S
            -C -c -f -t -F -H -L -N -g -G -J -j -q -Q -a -P -d -z" -- "$cur"))
    fi
}
complete -F _sipgrep sipgrep
