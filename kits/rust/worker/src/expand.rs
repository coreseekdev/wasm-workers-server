// Copyright 2022 VMware, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::args::Args;
use proc_macro::TokenStream;
use quote::quote;
use syn::parse_macro_input;

/// Expand the given input after processing by the macro
pub fn expand_macro(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args: Args = parse_macro_input!(attr as Args);
    if args.has_stream() {
        return expand_stream_macro_with_args(&args, item);
    }
    let handler_fn = parse_macro_input!(item as syn::ItemFn);
    let handler_fn_name = &handler_fn.sig.ident;

    let mut call_arguments = vec![quote! { input.to_http_request() }];

    if args.has_params() {
        call_arguments.push(quote! { params });
    }

    if args.has_cache() {
        call_arguments.push(quote! { &mut cache });
    }

    let main_fn = quote! {
        use wasm_workers_rs::io::{Input, Output};
        use std::io::stdin;

        fn main() {
            let input = Input::new(stdin());
            let error = Output::new(
                "There was an error running the handler",
                500,
                None,
                None,
                false
            ).to_json().unwrap();

            if let Ok(input) = input {
                let mut cache = input.cache_data();
                let params = input.params();

                if let Ok(response) = #handler_fn_name(#(#call_arguments),*) {
                    match Output::from_response(response, cache).to_json() {
                        Ok(res) => println!("{}", res),
                        Err(_) => println!("{}", error)
                    }
                } else {
                    println!("{}", error)
                }
            } else {
                println!("{}", error)
            }
        }

        #handler_fn
    };

    TokenStream::from(main_fn)
}

pub fn expand_stream_macro(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args: Args = parse_macro_input!(attr as Args);
    expand_stream_macro_with_args(&args, item)
}

fn expand_stream_macro_with_args(args: &Args, item: TokenStream) -> TokenStream {
    let handler_fn = parse_macro_input!(item as syn::ItemFn);
    let handler_fn_name = &handler_fn.sig.ident;

    let mut call_arguments = vec![quote! { __req }];
    if args.has_params() {
        call_arguments.push(quote! { __params });
    }

    let main_fn = quote! {
        fn main() {
            let __req = wasm_workers_rs::web::Request::from_host();
            let __params_map = __req.params().clone();
            let __params = &__params_map;
            let __result = #handler_fn_name(#(#call_arguments),*);
            wasm_workers_rs::web::finish_response(__result);
        }

        #handler_fn
    };

    TokenStream::from(main_fn)
}
